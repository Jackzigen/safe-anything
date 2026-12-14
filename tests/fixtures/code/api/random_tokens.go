package api

import "math/rand"

func tokens() {
	resetToken := rand.Intn(1000000)
	sessionID := fmt.Sprintf("%x", rand.Int63())
	var otp int = rand.Intn(9999)
	apiKey := strconv.FormatUint(rand.Uint64(), 36)
	tokenLength := rand.Intn(16)
	jitter := rand.Intn(100)
	_, _, _, _, _ = resetToken, sessionID, otp, apiKey, tokenLength
	_ = jitter
}
