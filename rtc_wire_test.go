package dtls

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/pion/dtls/v3/pkg/protocol"
	"github.com/pion/dtls/v3/pkg/protocol/recordlayer"
	"github.com/pion/transport/v5/netctx"
)

type rtcWireSink struct {
	netctx.PacketConn
	verify func([]byte)
}

func (sink *rtcWireSink) WriteToContext(_ context.Context, data []byte, _ net.Addr) (int, error) {
	if sink.verify != nil {
		sink.verify(data)
	}
	return len(data), nil
}

func rtcTestSuite(t testing.TB, id CipherSuiteID) CipherSuite {
	t.Helper()
	suite := cipherSuiteForID(id, nil)
	if err := suite.Init(bytes.Repeat([]byte{1}, 48), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), true); err != nil {
		t.Fatal(err)
	}
	return suite
}
func rtcDataPacket(payload []byte) *packet {
	return &packet{record: &recordlayer.RecordLayer{Header: recordlayer.Header{Epoch: 1, Version: protocol.Version1_2}, Content: &protocol.ApplicationData{Data: payload}}, shouldEncrypt: true}
}
func TestRTCGCMWire(t *testing.T) {
	for _, id := range []CipherSuiteID{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8} {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			reference := rtcTestSuite(t, id)
			sink := &rtcWireSink{}
			c := &Conn{nextConn: sink}
			c.state.cipherSuite = rtcTestSuite(t, id)
			var want []byte
			writes := 0
			sink.verify = func(wire []byte) {
				writes++
				if !bytes.Equal(wire, want) {
					t.Fatalf("ciphertext mismatch at write %d", writes)
				}
			}
			for seq, n := range []int{1200, 0, 1, 1498, 1499, 1500, 1536, 16000, 59, 1200} {
				payload := bytes.Repeat([]byte{byte(n)}, n)
				original := bytes.Clone(payload)
				p := rtcDataPacket(payload)
				ref := rtcDataPacket(original)
				ref.record.Header.SequenceNumber = uint64(seq)
				raw, err := ref.record.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				want, err = reference.Encrypt(ref.record, raw)
				if err != nil {
					t.Fatal(err)
				}
				if err = c.writePackets(context.Background(), []*packet{p}); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(payload, original) || writes != seq+1 {
					t.Fatal("payload or write count")
				}
			}
		})
	}
}
func BenchmarkRTCWriteGCM(b *testing.B) {
	c := &Conn{nextConn: &rtcWireSink{}}
	c.state.cipherSuite = rtcTestSuite(b, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
	p := rtcDataPacket(make([]byte, 1200))
	ctx := context.Background()
	b.ReportAllocs()
	b.SetBytes(1200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := c.writePackets(ctx, []*packet{p}); err != nil {
			b.Fatal(err)
		}
	}
}
