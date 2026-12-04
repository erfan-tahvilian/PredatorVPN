// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/scrypt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
)

// Same authenticated format and KDF parameters as Desktop backup v1.
// Only portable preferences and account addresses are included.
var backupMagic = []byte("PREDATOR-BACKUP-1\x00")

const backupLimit = 1024 * 1024

var backupKeys = []string{"theme", "accentColor", "locationSort", "transport", "mtu", "favoriteLocations", "preferredCountries", "automaticUpdates"}
var backupEmail = regexp.MustCompile("^[^\\s@<>\\x00-\\x1f\\x7f]+@[^\\s@<>\\x00-\\x1f\\x7f]+\\.[^\\s@<>\\x00-\\x1f\\x7f]+$")

func backupSort(v string) bool {
	return v == "ping-asc" || v == "ping-desc" || v == "name-asc" || v == "name-desc"
}
func backupSettings(s object) (object, error) {
	if len(s) != len(backupKeys) {
		return nil, errors.New("Invalid backup preferences")
	}
	candidate := defaults()
	for _, key := range backupKeys {
		v, ok := s[key]
		if !ok {
			return nil, errors.New("Incomplete backup preferences")
		}
		candidate[key] = v
	}
	if !backupSort(str(s, "locationSort")) {
		return nil, errors.New("Invalid location sort")
	}
	if err := validate(candidate); err != nil {
		return nil, err
	}
	out := object{}
	for _, key := range backupKeys {
		original, _ := json.Marshal(s[key])
		normalized, _ := json.Marshal(candidate[key])
		if !bytes.Equal(original, normalized) {
			return nil, errors.New("Invalid backup preference")
		}
		out[key] = candidate[key]
	}
	return out, nil
}
func parsePortableBackup(p object) (object, error) {
	if len(p) != 3 || num(p, "schema") != 1 {
		return nil, errors.New("Unsupported backup format")
	}
	s, err := backupSettings(obj(p, "settings"))
	if err != nil {
		return nil, err
	}
	raw, ok := p["accounts"].([]any)
	if !ok || len(raw) > 100 {
		return nil, errors.New("Invalid backup accounts")
	}
	accounts := []any{}
	seen := map[string]bool{}
	for _, v := range raw {
		email, ok := v.(string)
		if !ok || len(utf16.Encode([]rune(email))) > 254 || !backupEmail.MatchString(email) || strings.ContainsFunc(email, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return nil, errors.New("Invalid backup account address")
		}
		key := strings.ToLower(email)
		if !seen[key] {
			seen[key] = true
			accounts = append(accounts, email)
		}
	}
	return object{"schema": 1, "settings": s, "accounts": accounts}, nil
}
func backupCipher(password string, salt []byte) (cipher.AEAD, error) {
	if len(utf16.Encode([]rune(password))) < 12 || len(password) > 1024 {
		return nil, errors.New("Use a passphrase of at least 12 characters (maximum 1024 bytes)")
	}
	secret := []byte(password)
	defer clear(secret)
	key, err := scrypt.Key(secret, salt, 65536, 8, 2, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func encryptPortableBackup(payload object, password string) ([]byte, error) {
	p, err := parsePortableBackup(payload)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	if len(plain) > backupLimit-128 {
		return nil, errors.New("Backup is too large")
	}
	salt, nonce := make([]byte, 16), make([]byte, 12)
	if _, err = rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	gcm, err := backupCipher(password, salt)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plain, backupMagic)
	tag := len(sealed) - gcm.Overhead()
	out := append([]byte{}, backupMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed[tag:]...)
	out = append(out, sealed[:tag]...)
	return out, nil
}
func decryptPortableBackup(packet []byte, password string) (object, error) {
	n := len(backupMagic)
	if len(packet) <= n+44 || len(packet) > backupLimit || !bytes.Equal(packet[:n], backupMagic) {
		return nil, errors.New("Invalid encrypted backup")
	}
	gcm, err := backupCipher(password, packet[n:n+16])
	if err != nil {
		return nil, err
	}
	ciphertext := append([]byte{}, packet[n+44:]...)
	ciphertext = append(ciphertext, packet[n+28:n+44]...)
	plain, err := gcm.Open(nil, packet[n+16:n+28], ciphertext, backupMagic)
	if err != nil {
		return nil, errors.New("Backup could not be unlocked. Check passphrase and integrity")
	}
	defer clear(plain)
	var payload object
	if json.Unmarshal(plain, &payload) != nil {
		return nil, errors.New("Invalid backup payload")
	}
	return parsePortableBackup(payload)
}
func (b *Backend) backupReadyLocked() bool {
	return b.connection == "disconnected" && !b.busy && b.pingCancel == nil && b.pending == nil
}
func (b *Backend) exportPortableBackup(password string, include bool, sort string) (string, error) {
	b.mu.Lock()
	if !b.backupReadyLocked() {
		b.mu.Unlock()
		return "", errors.New("Disconnect and finish account operations before backup")
	}
	settings := object{}
	for _, key := range backupKeys {
		settings[key] = b.settings[key]
	}
	if !backupSort(sort) {
		sort = str(b.settings, "locationSort")
	}
	if !backupSort(sort) {
		sort = "ping-asc"
	}
	settings["locationSort"] = sort
	accounts := []any{}
	if include {
		for _, a := range b.accounts {
			accounts = append(accounts, str(a, "email"))
		}
	}
	payload := copyObject(object{"schema": 1, "settings": settings, "accounts": accounts})
	b.mu.Unlock()
	packet, err := encryptPortableBackup(payload, password)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(packet), nil
}
func (b *Backend) restorePortableBackup(encoded, password string, apply bool) (object, error) {
	if len(encoded) > base64.StdEncoding.EncodedLen(backupLimit) {
		return nil, errors.New("Backup is too large")
	}
	b.mu.Lock()
	ready := b.backupReadyLocked()
	b.mu.Unlock()
	if !ready {
		return nil, errors.New("Disconnect and finish account operations before restore")
	}
	packet, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, errors.New("Invalid encrypted backup")
	}
	payload, err := decryptPortableBackup(packet, password)
	if err != nil {
		return nil, err
	}
	// Serialize with the secure vault writer; no settings/accounts become visible
	// before the combined payload has been committed.
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.backupReadyLocked() {
		return nil, errors.New("Connection state changed. Restore cancelled")
	}
	settings := copyObject(b.settings)
	for k, v := range obj(payload, "settings") {
		settings[k] = v
	}
	if err = validate(settings); err != nil {
		return nil, err
	}
	existing := map[string]bool{}
	accounts := append([]object{}, b.accounts...)
	for _, a := range accounts {
		existing[strings.ToLower(str(a, "email"))] = true
	}
	added := 0
	for _, v := range list(payload, "accounts") {
		email := v.(string)
		if existing[strings.ToLower(email)] {
			continue
		}
		if len(accounts) >= 20 {
			return nil, errors.New("Restoring would exceed the 20-account Android limit")
		}
		id := make([]byte, 16)
		if _, err = rand.Read(id); err != nil {
			return nil, err
		}
		accounts = append(accounts, object{"id": hex.EncodeToString(id), "email": email, "auth": nil, "status": "sign-in-required", "quota": nil})
		added++
	}
	result := object{"added": added, "settings": len(backupKeys)}
	if !apply {
		return result, nil
	}
	raw, err := json.Marshal(object{"schema": 2, "settings": settings, "accounts": accounts, "activeAccountId": b.activeAccountID, "accountPreferences": b.accountPreferences, "totalTraffic": b.totalTraffic, "sessionTraffic": b.sessionTraffic, "servers": b.servers})
	if err != nil {
		return nil, err
	}
	if err = b.host.Save(string(raw)); err != nil {
		return nil, err
	}
	b.settings = settings
	b.accounts = accounts
	return result, nil
}
