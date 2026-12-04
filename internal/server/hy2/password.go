package hy2

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// LinePassword derives a subscription credential without exposing or storing the user's UUID.
func LinePassword(masterKey []byte, uuid, nodeID string) (string, error) {
	if len(masterKey) == 0 {
		return "", fmt.Errorf("HY2 line credential requires the center master key")
	}
	derive := hmac.New(sha256.New, masterKey)
	derive.Write([]byte("edgelink/hysteria2/line-password/v1"))
	mac := hmac.New(sha256.New, derive.Sum(nil))
	fmt.Fprintf(mac, "%d:%s%s", len(uuid), uuid, nodeID)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
