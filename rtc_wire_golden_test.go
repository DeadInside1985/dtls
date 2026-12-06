package dtls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestRTCWireGolden(t *testing.T) {
	// Reference digest covers consecutive datagrams built by unmodified DTLS v3.1.16.
	const reference = "0b29466b881652c6f431a40c5a5a5204a79d40006021979fd352da062850c6b2"
	for worker := 0; worker < 8; worker++ {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			digest := sha256.New()
			c := &Conn{nextConn: &rtcWireSink{verify: func(w []byte) { _, _ = digest.Write(w) }}}
			c.state.cipherSuite = rtcTestSuite(t, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
			for j, size := range []int{1200, 0, 1499, 1500, 100, 4096, 1200, 1, 16, 1200} {
				payload := bytes.Repeat([]byte{byte(j + 3)}, size)
				if err := c.writePackets(context.Background(), []*packet{rtcDataPacket(payload)}); err != nil {
					t.Fatal(err)
				}
			}
			if got := fmt.Sprintf("%x", digest.Sum(nil)); got != reference {
				t.Fatalf("digest %s", got)
			}
		})
	}
}
