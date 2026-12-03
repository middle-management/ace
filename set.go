package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"unicode"

	"filippo.io/age"
	"golang.org/x/crypto/chacha20poly1305"
)

type Set struct {
	RecipientFiles []string `arg:"--recipient-file,-R,separate" help:"Encrypt to recipients listed at RECIPIENT-FILE. Can be repeated. Defaults to ./recipients.txt"`
	Recipients     []string `arg:"--recipient,-r,separate" help:"Encrypt to the specified RECIPIENT. Can be repeated."`
	EnvFile        string   `arg:"--env-file,-e" default:"./.env.ace" help:"Append the encrypted variables to this file"`
	EnvPairs       []string `arg:"positional" placeholder:"KEY=VALUE" help:"Variables to encrypt. When none are given they are read from stdin in .env format, which keeps values out of shell history"`
}

// validateKey rejects variable names that would corrupt the env file:
// names are stored in plain text in a line-oriented format, so a newline
// would split the entry (making the whole file undecryptable, since the
// name is bound into the value's AEAD), other whitespace or control
// characters produce entries the format cannot represent, and a leading
// '#' would be skipped as a comment when reading
func validateKey(key string) error {
	if key == "" {
		return fmt.Errorf("empty variable name")
	}
	if key[0] == '#' {
		return fmt.Errorf("invalid variable name %q: must not start with '#'", key)
	}
	for _, r := range key {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid variable name %q: must not contain whitespace or control characters", key)
		}
	}
	return nil
}

func parseRecipients(recs []string, files []string) ([]age.Recipient, error) {
	if len(files) == 0 {
		files = []string{"./recipients.txt"}
	}

	var recipients []age.Recipient
	for _, r := range recs {
		rec, err := parseRecipient(r)
		if err != nil {
			return nil, err
		}
		recipients = append(recipients, rec)
	}
	for _, r := range files {
		rec, err := func() ([]age.Recipient, error) {
			rcp, err := os.Open(r)
			if err != nil {
				return nil, err
			}
			defer rcp.Close()
			return age.ParseRecipients(rcp)
		}()
		if err != nil {
			return nil, err
		}
		recipients = append(recipients, rec...)
	}
	return recipients, nil
}

// parseRecipient parses a single recipient given on the command line,
// accepting the same native age types as a recipients file: post-quantum
// hybrid (age1pq1...) and X25519 (age1...)
func parseRecipient(s string) (age.Recipient, error) {
	if strings.HasPrefix(s, "age1pq1") {
		return age.ParseHybridRecipient(s)
	}
	return age.ParseX25519Recipient(s)
}

// warnOnClassicRecipients nudges towards post-quantum keys when any recipient
// is a classic X25519 key. age won't mix the two kinds in one file, so the
// switch has to cover all recipients at once.
func warnOnClassicRecipients(recipients []age.Recipient) {
	classic := 0
	for _, r := range recipients {
		if _, ok := r.(*age.X25519Recipient); ok {
			classic++
		}
	}
	if classic > 0 {
		slog.Warn("encrypting to classic X25519 recipients, which are not post-quantum secure; switch all recipients to keys from `age-keygen -pq` (see \"Migrating to post-quantum keys\" in the README)", "classic", classic)
	}
}

// encryptBlock assembles a complete v2 block: a fresh block key encrypted
// to the recipients, followed by the sealed pairs and a blank line
func encryptBlock(recipients []age.Recipient, kvs [][2]string) (string, error) {
	blockKey := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(blockKey); err != nil {
		return "", err
	}

	buf := bytes.NewBuffer(nil)

	// encrypt the key using age
	err := func() error {
		w, err := age.Encrypt(buf, recipients...)
		if err != nil {
			return err
		}
		defer w.Close()

		_, err = w.Write(blockKey)
		if err != nil {
			return err
		}
		return nil
	}()
	if err != nil {
		return "", err
	}

	aead, err := chacha20poly1305.NewX(blockKey)
	if err != nil {
		return "", err
	}

	var block strings.Builder
	block.WriteString(ACE_PREFIX_V2 + base32.StdEncoding.EncodeToString(buf.Bytes()) + "\n")
	for _, kv := range kvs {
		nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(kv[1])+aead.Overhead())
		if _, err := rand.Read(nonce); err != nil {
			return "", err
		}

		// bind the variable name as additional data so the ciphertext
		// cannot be reused under another name
		secret := base32.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(kv[1]), []byte(kv[0])))
		block.WriteString(kv[0] + "=" + secret + "\n")
	}
	block.WriteString("\n")

	return block.String(), nil
}

func (cmd *Set) Run() error {
	recipients, err := parseRecipients(cmd.Recipients, cmd.RecipientFiles)
	if err != nil {
		return err
	}

	pairs := cmd.EnvPairs
	if len(pairs) == 0 {
		data, err := io.ReadAll(input)
		if err != nil {
			return err
		}
		var cur strings.Builder
		var inQuote byte
		var escaped bool
		for _, c := range data {
			if inQuote == 0 && c == '\n' {
				line := cur.String()
				cur.Reset()
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || trimmed[0] == '#' || !strings.Contains(line, "=") {
					continue
				}
				pairs = append(pairs, line)
			} else {
				cur.WriteByte(c)
				if escaped {
					escaped = false
				} else if c == '\\' && inQuote == '"' {
					escaped = true
				} else if inQuote == 0 && (c == '"' || c == '\'') {
					inQuote = c
				} else if c == inQuote {
					inQuote = 0
				}
			}
		}
		if line := cur.String(); strings.TrimSpace(line) != "" && strings.Contains(line, "=") {
			pairs = append(pairs, line)
		}
	}

	// validate all pairs before writing anything, so a bad value
	// cannot leave a partial block in the file
	var kvs [][2]string
	for _, p := range pairs {
		pair := strings.SplitN(p, "=", 2)
		if len(pair) != 2 {
			continue
		}
		if err := validateKey(pair[0]); err != nil {
			return err
		}
		if _, err := UnescapeValue(pair[1]); err != nil {
			return err
		}
		kvs = append(kvs, [2]string{pair[0], pair[1]})
	}
	if len(kvs) == 0 {
		return nil
	}

	// assemble the whole block in memory and append it in a single write
	block, err := encryptBlock(recipients, kvs)
	if err != nil {
		return err
	}
	warnOnClassicRecipients(recipients)

	dst, err := os.OpenFile(cmd.EnvFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}

	if _, err := io.WriteString(dst, block); err != nil {
		dst.Close()
		return err
	}

	return dst.Close()
}
