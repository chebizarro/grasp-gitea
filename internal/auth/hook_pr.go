package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// HeldPRHookToken derives a credential that is valid only for the Git
// pre-receive tip lookup, not for the bridge's administration routes.
func HeldPRHookToken(secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("grasp-gitea/v1/hook/held-pr-tip"))
	return hex.EncodeToString(mac.Sum(nil))
}
