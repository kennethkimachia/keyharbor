package gitx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrSignature means a commit is not signed by a trusted key.
var ErrSignature = errors.New("the remote has a commit that is not signed by a key you trust")

// ErrSigner means a file is not an SSH public key.
var ErrSigner = errors.New("not an SSH public key file")

// ReadSigner reads an SSH public key file, or the .pub file next to a private
// key, and returns "type base64" without the comment.
func ReadSigner(path string) (string, error) {
	if !strings.HasSuffix(path, ".pub") {
		path += ".pub" // Never open the private key itself.
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 || strings.Count(strings.TrimSpace(string(data)), "\n") > 0 {
		return "", ErrSigner
	}
	key := fields[0] + " " + fields[1]
	if _, err := SignerFingerprint(key); err != nil {
		return "", err
	}
	return key, nil
}

// SignerFingerprint returns the fingerprint ssh-keygen shows for a key.
func SignerFingerprint(key string) (string, error) {
	kind, encoded, ok := strings.Cut(key, " ")
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if !ok || err != nil || !strings.Contains(string(blob), kind) {
		return "", ErrSigner
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// SignersFile returns the content of Git's "allowed signers" file.
func SignersFile(keys []string) []byte {
	var b strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&b, "keyharbor namespaces=\"git\" %s\n", key)
	}
	return []byte(b.String())
}

// VerifySignatures checks that every commit after from, up to and including
// to, is signed by one of the keys in signersFile. If from is empty, only the
// newest commit is checked.
func (r *Repo) VerifySignatures(ctx context.Context, from, to, signersFile string, keys []string) error {
	trusted := map[string]bool{}
	for _, key := range keys {
		print, err := SignerFingerprint(key)
		if err != nil {
			return err
		}
		trusted[print] = true
	}
	scope := []string{from + ".." + to}
	if from == "" {
		scope = []string{"-1", to}
	}
	out, err := r.git(ctx, nil, append([]string{
		"-c", "gpg.ssh.allowedSignersFile=" + signersFile, "-c", "gpg.minTrustLevel=fully",
		"log", "--format=%G? %GF",
	}, scope...)...)
	if err != nil {
		return err
	}
	list := strings.TrimSpace(string(out))
	if list == "" && from != "" {
		return nil // Nothing new to check.
	}
	for line := range strings.SplitSeq(list, "\n") {
		// The fingerprint is checked as well, because "G" alone would also
		// accept a GPG key from the user's own keyring.
		status, print, _ := strings.Cut(line, " ")
		if status != "G" || !trusted[print] {
			return ErrSignature
		}
	}
	return nil
}
