package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	ProtoMagic     uint16 = 0x5343
	MaxPayloadSize uint32 = 4 * 1024 * 1024
)

const (
	OpAuth                            uint16 = 0x0001
	OpEstablishContext                uint16 = 0x0002
	OpReleaseContext                  uint16 = 0x0003
	OpCancel                          uint16 = 0x0004
	OpIsValidContext                  uint16 = 0x0005
	OpListReaders                     uint16 = 0x0006
	OpListReaderGroups                uint16 = 0x0007
	OpGetStatusChange                 uint16 = 0x0008
	OpConnect                         uint16 = 0x0009
	OpReconnect                       uint16 = 0x000A
	OpDisconnect                      uint16 = 0x000B
	OpBeginTransaction                uint16 = 0x000C
	OpEndTransaction                  uint16 = 0x000D
	OpTransmit                        uint16 = 0x000E
	OpControl                         uint16 = 0x000F
	OpStatus                          uint16 = 0x0010
	OpState                           uint16 = 0x0011
	OpGetAttrib                       uint16 = 0x0012
	OpSetAttrib                       uint16 = 0x0013
	OpGetTransmitCount                uint16 = 0x0014
	OpReadCache                       uint16 = 0x0015
	OpWriteCache                      uint16 = 0x0016
	OpGetDeviceTypeId                 uint16 = 0x0017
	OpGetReaderDeviceInstanceId       uint16 = 0x0018
	OpGetReaderIcon                   uint16 = 0x0019
	OpListReadersWithDeviceInstanceId uint16 = 0x001A
	OpGetPin                          uint16 = 0x001B
)

func readFrame(r io.Reader) (uint16, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	magic := binary.LittleEndian.Uint16(hdr[0:2])
	if magic != ProtoMagic {
		return 0, nil, fmt.Errorf("invalid magic: 0x%04x", magic)
	}
	op := binary.LittleEndian.Uint16(hdr[2:4])
	length := binary.LittleEndian.Uint32(hdr[4:8])
	if length > MaxPayloadSize {
		return 0, nil, fmt.Errorf("payload too large: %d", length)
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return op, payload, nil
}

func writeFrame(w io.Writer, op uint16, payload []byte) error {
	var hdr [8]byte
	binary.LittleEndian.PutUint16(hdr[0:2], ProtoMagic)
	binary.LittleEndian.PutUint16(hdr[2:4], op)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

type Reader struct {
	b []byte
	o int
}

func NewReader(b []byte) *Reader {
	return &Reader{b: b}
}

func (r *Reader) ReadU8() (uint8, error) {
	if r.o+1 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := r.b[r.o]
	r.o++
	return v, nil
}

func (r *Reader) ReadU32() (uint32, error) {
	if r.o+4 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.LittleEndian.Uint32(r.b[r.o : r.o+4])
	r.o += 4
	return v, nil
}

func (r *Reader) ReadBytes() ([]byte, error) {
	n, err := r.ReadU32()
	if err != nil {
		return nil, err
	}
	if uint64(r.o)+uint64(n) > uint64(len(r.b)) {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, n)
	copy(out, r.b[r.o:r.o+int(n)])
	r.o += int(n)
	return out, nil
}

func (r *Reader) ReadString() (string, error) {
	b, err := r.ReadBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *Reader) ReadOptStringList() ([]string, bool, error) {
	present, err := r.ReadU8()
	if err != nil {
		return nil, false, err
	}
	if present == 0 {
		return nil, false, nil
	}
	cnt, err := r.ReadU32()
	if err != nil {
		return nil, false, err
	}
	if cnt > 4096 {
		return nil, false, errors.New("string list too long")
	}
	out := make([]string, 0, cnt)
	for i := uint32(0); i < cnt; i++ {
		s, err := r.ReadString()
		if err != nil {
			return nil, false, err
		}
		out = append(out, s)
	}
	return out, true, nil
}

type Writer struct {
	buf bytes.Buffer
}

func (w *Writer) Bytes() []byte {
	return w.buf.Bytes()
}

func (w *Writer) WriteU8(v uint8) {
	w.buf.WriteByte(v)
}

func (w *Writer) WriteU32(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.buf.Write(b[:])
}

func (w *Writer) WriteI32(v int32) {
	w.WriteU32(uint32(v))
}

func (w *Writer) WriteBytes(b []byte) {
	w.WriteU32(uint32(len(b)))
	if len(b) > 0 {
		w.buf.Write(b)
	}
}

func (w *Writer) WriteString(s string) {
	w.WriteBytes([]byte(s))
}

func (w *Writer) WriteOptStringList(list []string, present bool) {
	if !present {
		w.WriteU8(0)
		return
	}
	w.WriteU8(1)
	w.WriteU32(uint32(len(list)))
	for _, s := range list {
		w.WriteString(s)
	}
}
