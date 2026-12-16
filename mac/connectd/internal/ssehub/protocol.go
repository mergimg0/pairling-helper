package ssehub

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	FrameMagic        uint16 = 0x5042 // "PB"
	ProtocolVersion   uint8  = 1
	HeaderSize               = 32
	MaxTopicLen       uint16 = 256
	MaxPayloadLen     uint32 = 512 * 1024
	DefaultRingSlots         = 300
	CatalogRingSlots         = 256
	SubscriberBufSize        = 1024
)

// Opcodes for connectd-bus.sock.
const (
	OpHello      uint8 = 0x01
	OpHelloAck   uint8 = 0x02
	OpPublish    uint8 = 0x10
	OpResetTopic uint8 = 0x11
	OpRevoke     uint8 = 0x12
	OpDemand     uint8 = 0x20
	OpPing       uint8 = 0x30
	OpPong       uint8 = 0x31
)

// Bitflags on OpPublish / OpResetTopic frames.
const (
	FlagReplayable      uint8 = 0x01
	FlagLatestOnly      uint8 = 0x02
	FlagTerminal        uint8 = 0x04
	FlagPreformattedSSE uint8 = 0x08
)

var (
	ErrBadMagic      = errors.New("ssehub: invalid frame magic")
	ErrBadVersion    = errors.New("ssehub: unsupported protocol version")
	ErrTopicTooBig   = errors.New("ssehub: topic exceeds cap")
	ErrPayloadTooBig = errors.New("ssehub: payload exceeds cap")
)

// Frame is one immutable wire message on connectd-bus.sock.
// Hot fan-out shares the same *Frame pointer across every subscriber without
// re-encoding or copying Payload.
type Frame struct {
	Opcode     uint8
	Flags      uint8
	Generation uint64
	Seq        uint64
	Topic      string
	Payload    []byte
}

// WriteFrame writes the 32-byte big-endian header (!HBBBBHIIQQ) + topic + payload.
func WriteFrame(w io.Writer, f *Frame) error {
	if len(f.Topic) > int(MaxTopicLen) {
		return ErrTopicTooBig
	}
	if uint64(len(f.Payload)) > uint64(MaxPayloadLen) {
		return ErrPayloadTooBig
	}
	var hdr [HeaderSize]byte
	binary.BigEndian.PutUint16(hdr[0:2], FrameMagic)
	hdr[2] = ProtocolVersion
	hdr[3] = f.Opcode
	hdr[4] = f.Flags
	hdr[5] = 0
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(f.Topic)))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(f.Payload)))
	binary.BigEndian.PutUint32(hdr[12:16], 0)
	binary.BigEndian.PutUint64(hdr[16:24], f.Generation)
	binary.BigEndian.PutUint64(hdr[24:32], f.Seq)

	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(f.Topic) > 0 {
		if _, err := io.WriteString(w, f.Topic); err != nil {
			return err
		}
	}
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadFrame decodes one 32-byte big-endian frame from r.
func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	magic := binary.BigEndian.Uint16(hdr[0:2])
	if magic != FrameMagic {
		return nil, fmt.Errorf("%w: 0x%04x", ErrBadMagic, magic)
	}
	if hdr[2] != ProtocolVersion {
		return nil, fmt.Errorf("%w: %d", ErrBadVersion, hdr[2])
	}
	topicLen := binary.BigEndian.Uint16(hdr[6:8])
	if topicLen > MaxTopicLen {
		return nil, ErrTopicTooBig
	}
	payloadLen := binary.BigEndian.Uint32(hdr[8:12])
	if payloadLen > MaxPayloadLen {
		return nil, ErrPayloadTooBig
	}

	var topic string
	if topicLen > 0 {
		tb := make([]byte, topicLen)
		if _, err := io.ReadFull(r, tb); err != nil {
			return nil, err
		}
		topic = string(tb)
	}
	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
	}
	return &Frame{
		Opcode:     hdr[3],
		Flags:      hdr[4],
		Generation: binary.BigEndian.Uint64(hdr[16:24]),
		Seq:        binary.BigEndian.Uint64(hdr[24:32]),
		Topic:      topic,
		Payload:    payload,
	}, nil
}

type HelloPayload struct {
	Token           string `json:"token"`
	InstanceID      string `json:"instance_id"`
	ProtocolVersion int    `json:"protocol_version"`
	RevocationEpoch uint64 `json:"revocation_epoch"`
}

type HelloAckPayload struct {
	OK              bool   `json:"ok"`
	ConnectdPID     int    `json:"connectd_pid"`
	ActiveStreams   int    `json:"active_streams"`
	RevocationEpoch uint64 `json:"revocation_epoch,omitempty"`
}

type RevokePayload struct {
	Scope           string `json:"scope"`
	DeviceID        string `json:"device_id,omitempty"`
	TokenHash       string `json:"token_hash,omitempty"`
	RevocationEpoch uint64 `json:"revocation_epoch"`
}

type DemandPayload struct {
	Subscribers      int `json:"subscribers"`
	TotalLiveStreams int `json:"total_live_streams"`
	KeepAwakeStreams int `json:"keep_awake_streams"`
}

type RingBound struct {
	Generation uint64 `json:"generation"`
	OldestSeq  uint64 `json:"oldest_seq"`
	LatestSeq  uint64 `json:"latest_seq"`
}

type StreamOpenRequest struct {
	SchemaVersion int                  `json:"schema_version"`
	Method        string               `json:"method"`
	Path          string               `json:"path"`
	Query         string               `json:"query"`
	StreamID      string               `json:"stream_id"`
	RingBounds    map[string]RingBound `json:"ring_bounds"`
}

type AuthBinding struct {
	DeviceID        string `json:"device_id"`
	TokenHash       string `json:"token_hash"`
	RevocationEpoch uint64 `json:"revocation_epoch"`
}

type LeaseSpec struct {
	Bucket       string `json:"bucket"`
	MaxPerBucket int    `json:"max_per_bucket"`
}

type LifecycleSpec struct {
	MaxDurationSeconds  int    `json:"max_duration_seconds"`
	KeepaliveSeconds    int    `json:"keepalive_seconds"`
	KeepaliveFrame      string `json:"keepalive_frame"`
	DoneFrame           string `json:"done_frame"`
	GapFrame            string `json:"gap_frame"`
	CountsForKeepAwake  bool   `json:"counts_for_keep_awake"`
	SilentControlFrames bool   `json:"silent_control_frames,omitempty"`
}

type SubscriptionSpec struct {
	Topic              string `json:"topic"`
	Kind               string `json:"kind"` // "ordered_ring" | "latest_only" | "live_only"
	ExpectedGeneration uint64 `json:"expected_generation"`
	AfterSeq           uint64 `json:"after_seq"`
	FallbackOnGap      string `json:"fallback_on_gap"`
}

type BrokerSpliceSpec struct {
	Mode            string `json:"mode"`                        // "raw_tail" | "surface_v2"
	BrokerID        string `json:"broker_id"`                   // canonical PTYBrokerSession.session_id
	PublicSessionID string `json:"public_session_id,omitempty"` // wire session_id for surface_v2
	SinceOffset     int64  `json:"since_offset"`                // byte offset cursor
	SinceGeneration uint64 `json:"since_generation,omitempty"`  // base generation after initial snapshot
	LastScreenHash  string `json:"last_screen_hash,omitempty"`  // screen_hash of initial snapshot
	Deltas          bool   `json:"deltas,omitempty"`            // true: delta_v2; false: snapshot_v2
}

type StreamPlan struct {
	Mode          string             `json:"mode"` // "stream" | "passthrough"
	Headers       map[string]string  `json:"headers,omitempty"`
	AuthBinding   AuthBinding        `json:"auth_binding,omitempty"`
	Lease         *LeaseSpec         `json:"lease,omitempty"`
	Lifecycle     LifecycleSpec      `json:"lifecycle,omitempty"`
	InitialFrames []string           `json:"initial_frames,omitempty"`
	Subscriptions []SubscriptionSpec `json:"subscriptions,omitempty"`
	BrokerSplice  *BrokerSpliceSpec  `json:"broker_splice,omitempty"`
}
