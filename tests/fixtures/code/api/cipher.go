package api

import (
	"crypto/aes"
	"crypto/des"
	"crypto/rc4"
)

func weak(key []byte) {
	b, _ := des.NewCipher(key)
	t, _ := des.NewTripleDESCipher(key)
	s, _ := rc4.NewCipher(key)
	x, _ := des . NewCipher(key)
	_, _, _, _ = b, t, s, x
}

func strong(key []byte) {
	a, _ := aes.NewCipher(key)
	_ = a
}
