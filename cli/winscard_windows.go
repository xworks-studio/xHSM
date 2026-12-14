//go:build windows

package main

import (
	"encoding/binary"
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	SCARD_S_SUCCESS          int32  = 0
	SCARD_E_CANCELLED        int32  = -2146435070 // 0x80100002
	SCARD_E_INVALID_HANDLE   int32  = -2146435069 // 0x80100003
	SCARD_E_INVALID_PARAM    int32  = -2146435068 // 0x80100004
	SCARD_E_INSUFFICIENT_BUF int32  = -2146435064 // 0x80100008
	SCARD_E_NO_ACCESS        int32  = -2146435033 // 0x80100027
	SCARD_E_NO_READERS       int32  = -2146435026 // 0x8010002E
	SCARD_E_UNSUPPORTED_FEAT int32  = -2146435038 // 0x80100022
	SCARD_SHARE_EXCLUSIVE    uint32 = 1
	SCARD_SHARE_SHARED       uint32 = 2
	SCARD_LEAVE_CARD         uint32 = 0
	SCARD_RESET_CARD         uint32 = 1
	SCARD_UNPOWER_CARD       uint32 = 2
)

var (
	modWinSCard                           = syscall.NewLazyDLL("winscard.dll")
	procSCardEstablishContext             = modWinSCard.NewProc("SCardEstablishContext")
	procSCardReleaseContext               = modWinSCard.NewProc("SCardReleaseContext")
	procSCardCancel                       = modWinSCard.NewProc("SCardCancel")
	procSCardIsValidContext               = modWinSCard.NewProc("SCardIsValidContext")
	procSCardListReadersW                 = modWinSCard.NewProc("SCardListReadersW")
	procSCardListReaderGroupsW            = modWinSCard.NewProc("SCardListReaderGroupsW")
	procSCardGetStatusChangeW             = modWinSCard.NewProc("SCardGetStatusChangeW")
	procSCardConnectW                     = modWinSCard.NewProc("SCardConnectW")
	procSCardReconnect                    = modWinSCard.NewProc("SCardReconnect")
	procSCardDisconnect                   = modWinSCard.NewProc("SCardDisconnect")
	procSCardBeginTransaction             = modWinSCard.NewProc("SCardBeginTransaction")
	procSCardEndTransaction               = modWinSCard.NewProc("SCardEndTransaction")
	procSCardTransmit                     = modWinSCard.NewProc("SCardTransmit")
	procSCardControl                      = modWinSCard.NewProc("SCardControl")
	procSCardStatusW                      = modWinSCard.NewProc("SCardStatusW")
	procSCardState                        = modWinSCard.NewProc("SCardState")
	procSCardGetAttrib                    = modWinSCard.NewProc("SCardGetAttrib")
	procSCardSetAttrib                    = modWinSCard.NewProc("SCardSetAttrib")
	procSCardGetTransmitCount             = modWinSCard.NewProc("SCardGetTransmitCount")
	procSCardReadCacheW                   = modWinSCard.NewProc("SCardReadCacheW")
	procSCardWriteCacheW                  = modWinSCard.NewProc("SCardWriteCacheW")
	procSCardGetDeviceTypeIdW             = modWinSCard.NewProc("SCardGetDeviceTypeIdW")
	procSCardGetReaderDeviceInstanceIdW   = modWinSCard.NewProc("SCardGetReaderDeviceInstanceIdW")
	procSCardGetReaderIconW               = modWinSCard.NewProc("SCardGetReaderIconW")
	procSCardListReadersWithDevInstanceId = modWinSCard.NewProc("SCardListReadersWithDeviceInstanceIdW")
)

type scardReaderStateW struct {
	szReader       *uint16
	pvUserData     uintptr
	dwCurrentState uint32
	dwEventState   uint32
	cbAtr          uint32
	rgbAtr         [36]byte
}

func encodeMultiSzW(list []string) []uint16 {
	var out []uint16
	for _, s := range list {
		u := utf16.Encode([]rune(s))
		out = append(out, u...)
		out = append(out, 0)
	}
	if len(out) == 0 {
		out = append(out, 0)
	}
	out = append(out, 0)
	return out
}

func decodeMultiSzW(buf []uint16) []string {
	var res []string
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] == 0 {
			if i == start {
				break
			}
			res = append(res, string(utf16.Decode(buf[start:i])))
			start = i + 1
		}
	}
	return res
}

func utf16Ptr(s string) (*uint16, []uint16) {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	return &u[0], u
}

func scEstablishContext(scope uint32) (uintptr, int32) {
	var ctx uintptr
	r1, _, _ := procSCardEstablishContext.Call(uintptr(scope), 0, 0, uintptr(unsafe.Pointer(&ctx)))
	return ctx, int32(r1)
}

func scReleaseContext(ctx uintptr) int32 {
	r1, _, _ := procSCardReleaseContext.Call(ctx)
	return int32(r1)
}

func scCancel(ctx uintptr) int32 {
	r1, _, _ := procSCardCancel.Call(ctx)
	return int32(r1)
}

func scIsValidContext(ctx uintptr) int32 {
	r1, _, _ := procSCardIsValidContext.Call(ctx)
	return int32(r1)
}

func scListReaders(ctx uintptr, groups []string, hasGroups bool) ([]string, int32) {
	var grpPtr uintptr
	var grpBuf []uint16
	if hasGroups {
		grpBuf = encodeMultiSzW(groups)
		grpPtr = uintptr(unsafe.Pointer(&grpBuf[0]))
	}
	var cch uint32
	r1, _, _ := procSCardListReadersW.Call(ctx, grpPtr, 0, uintptr(unsafe.Pointer(&cch)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS || cch == 0 {
		runtime.KeepAlive(grpBuf)
		return nil, rc
	}
	buf := make([]uint16, cch)
	r1, _, _ = procSCardListReadersW.Call(ctx, grpPtr, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&cch)))
	runtime.KeepAlive(grpBuf)
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	return decodeMultiSzW(buf[:cch]), SCARD_S_SUCCESS
}

func scListReaderGroups(ctx uintptr) ([]string, int32) {
	var cch uint32
	r1, _, _ := procSCardListReaderGroupsW.Call(ctx, 0, uintptr(unsafe.Pointer(&cch)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS || cch == 0 {
		return nil, rc
	}
	buf := make([]uint16, cch)
	r1, _, _ = procSCardListReaderGroupsW.Call(ctx, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&cch)))
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	return decodeMultiSzW(buf[:cch]), SCARD_S_SUCCESS
}

type statusChangeReqItem struct {
	reader   string
	curState uint32
	atr      []byte
}

type statusChangeRespItem struct {
	eventState uint32
	atr        []byte
}

func scGetStatusChange(ctx uintptr, timeout uint32, items []statusChangeReqItem) ([]statusChangeRespItem, int32) {
	if len(items) == 0 {
		r1, _, _ := procSCardGetStatusChangeW.Call(ctx, uintptr(timeout), 0, 0)
		return nil, int32(r1)
	}
	states := make([]scardReaderStateW, len(items))
	keep := make([][]uint16, len(items))
	for i, it := range items {
		p, buf := utf16Ptr(it.reader)
		keep[i] = buf
		states[i].szReader = p
		states[i].dwCurrentState = it.curState
		n := len(it.atr)
		if n > 36 {
			n = 36
		}
		states[i].cbAtr = uint32(n)
		copy(states[i].rgbAtr[:n], it.atr[:n])
	}
	r1, _, _ := procSCardGetStatusChangeW.Call(ctx, uintptr(timeout), uintptr(unsafe.Pointer(&states[0])), uintptr(len(states)))
	runtime.KeepAlive(keep)
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	out := make([]statusChangeRespItem, len(states))
	for i, st := range states {
		n := st.cbAtr
		if n > 36 {
			n = 36
		}
		atr := make([]byte, n)
		copy(atr, st.rgbAtr[:n])
		out[i] = statusChangeRespItem{eventState: st.dwEventState, atr: atr}
	}
	return out, SCARD_S_SUCCESS
}

func scConnect(ctx uintptr, reader string, shareMode, prefProto uint32) (uintptr, uint32, int32) {
	p, buf := utf16Ptr(reader)
	var card uintptr
	var active uint32
	r1, _, _ := procSCardConnectW.Call(ctx, uintptr(unsafe.Pointer(p)), uintptr(shareMode), uintptr(prefProto), uintptr(unsafe.Pointer(&card)), uintptr(unsafe.Pointer(&active)))
	runtime.KeepAlive(buf)
	return card, active, int32(r1)
}

func scReconnect(card uintptr, shareMode, prefProto, init uint32) (uint32, int32) {
	var active uint32
	r1, _, _ := procSCardReconnect.Call(card, uintptr(shareMode), uintptr(prefProto), uintptr(init), uintptr(unsafe.Pointer(&active)))
	return active, int32(r1)
}

func scDisconnect(card uintptr, disp uint32) int32 {
	r1, _, _ := procSCardDisconnect.Call(card, uintptr(disp))
	return int32(r1)
}

func scBeginTransaction(card uintptr) int32 {
	r1, _, _ := procSCardBeginTransaction.Call(card)
	return int32(r1)
}

func scEndTransaction(card uintptr, disp uint32) int32 {
	r1, _, _ := procSCardEndTransaction.Call(card, uintptr(disp))
	return int32(r1)
}

func scTransmit(card uintptr, sendProto uint32, sendExtra, sendBuf []byte, hasRecvPci bool, maxRecv uint32) (uint32, []byte, []byte, int32) {
	sendPci := make([]byte, 8+len(sendExtra))
	binary.LittleEndian.PutUint32(sendPci[0:4], sendProto)
	binary.LittleEndian.PutUint32(sendPci[4:8], uint32(len(sendPci)))
	copy(sendPci[8:], sendExtra)

	var recvPci []byte
	var recvPciPtr uintptr
	if hasRecvPci {
		recvPci = make([]byte, 64)
		binary.LittleEndian.PutUint32(recvPci[0:4], sendProto)
		binary.LittleEndian.PutUint32(recvPci[4:8], uint32(len(recvPci)))
		recvPciPtr = uintptr(unsafe.Pointer(&recvPci[0]))
	}
	if maxRecv == 0 {
		maxRecv = 65538
	}
	if maxRecv > 262144 {
		maxRecv = 262144
	}
	recvBuf := make([]byte, maxRecv)
	recvLen := maxRecv
	var sendPtr uintptr
	if len(sendBuf) > 0 {
		sendPtr = uintptr(unsafe.Pointer(&sendBuf[0]))
	}

	r1, _, _ := procSCardTransmit.Call(card, uintptr(unsafe.Pointer(&sendPci[0])), sendPtr, uintptr(len(sendBuf)), recvPciPtr, uintptr(unsafe.Pointer(&recvBuf[0])), uintptr(unsafe.Pointer(&recvLen)))
	runtime.KeepAlive(sendPci)
	runtime.KeepAlive(sendBuf)
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS {
		return 0, nil, nil, rc
	}
	var outRecvProto uint32
	var outRecvExtra []byte
	if hasRecvPci && len(recvPci) >= 8 {
		outRecvProto = binary.LittleEndian.Uint32(recvPci[0:4])
		pciLen := binary.LittleEndian.Uint32(recvPci[4:8])
		if pciLen > 8 && int(pciLen) <= len(recvPci) {
			outRecvExtra = append([]byte(nil), recvPci[8:pciLen]...)
		}
	}
	if recvLen > uint32(len(recvBuf)) {
		recvLen = uint32(len(recvBuf))
	}
	return outRecvProto, outRecvExtra, recvBuf[:recvLen], SCARD_S_SUCCESS
}

func scControl(card uintptr, code uint32, inBuf []byte, maxOut uint32) ([]byte, int32) {
	if maxOut > 262144 {
		maxOut = 262144
	}
	var inPtr uintptr
	if len(inBuf) > 0 {
		inPtr = uintptr(unsafe.Pointer(&inBuf[0]))
	}
	var outBuf []byte
	var outPtr uintptr
	if maxOut > 0 {
		outBuf = make([]byte, maxOut)
		outPtr = uintptr(unsafe.Pointer(&outBuf[0]))
	}
	var returned uint32
	r1, _, _ := procSCardControl.Call(card, uintptr(code), inPtr, uintptr(len(inBuf)), outPtr, uintptr(maxOut), uintptr(unsafe.Pointer(&returned)))
	runtime.KeepAlive(inBuf)
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	if returned > uint32(len(outBuf)) {
		returned = uint32(len(outBuf))
	}
	return outBuf[:returned], SCARD_S_SUCCESS
}

func scStatus(card uintptr) ([]string, uint32, uint32, []byte, int32) {
	var cch, state, proto, atrLen uint32
	r1, _, _ := procSCardStatusW.Call(card, 0, uintptr(unsafe.Pointer(&cch)), uintptr(unsafe.Pointer(&state)), uintptr(unsafe.Pointer(&proto)), 0, uintptr(unsafe.Pointer(&atrLen)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, 0, 0, nil, rc
	}
	if cch == 0 {
		cch = 256
	}
	if atrLen == 0 {
		atrLen = 36
	}
	nameBuf := make([]uint16, cch)
	atrBuf := make([]byte, atrLen)
	r1, _, _ = procSCardStatusW.Call(card, uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&cch)), uintptr(unsafe.Pointer(&state)), uintptr(unsafe.Pointer(&proto)), uintptr(unsafe.Pointer(&atrBuf[0])), uintptr(unsafe.Pointer(&atrLen)))
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, 0, 0, nil, rc
	}
	return decodeMultiSzW(nameBuf[:cch]), state, proto, atrBuf[:atrLen], SCARD_S_SUCCESS
}

func scState(card uintptr) (uint32, uint32, []byte, int32) {
	var state, proto uint32
	var atrLen uint32 = 36
	atrBuf := make([]byte, atrLen)
	r1, _, _ := procSCardState.Call(card, uintptr(unsafe.Pointer(&state)), uintptr(unsafe.Pointer(&proto)), uintptr(unsafe.Pointer(&atrBuf[0])), uintptr(unsafe.Pointer(&atrLen)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS {
		return 0, 0, nil, rc
	}
	if atrLen > uint32(len(atrBuf)) {
		atrLen = uint32(len(atrBuf))
	}
	return state, proto, atrBuf[:atrLen], SCARD_S_SUCCESS
}

func scGetAttrib(card uintptr, attrId uint32) ([]byte, int32) {
	var cb uint32
	r1, _, _ := procSCardGetAttrib.Call(card, uintptr(attrId), 0, uintptr(unsafe.Pointer(&cb)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS || cb == 0 {
		return nil, rc
	}
	buf := make([]byte, cb)
	r1, _, _ = procSCardGetAttrib.Call(card, uintptr(attrId), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&cb)))
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	return buf[:cb], SCARD_S_SUCCESS
}

func scSetAttrib(card uintptr, attrId uint32, val []byte) int32 {
	var p uintptr
	if len(val) > 0 {
		p = uintptr(unsafe.Pointer(&val[0]))
	}
	r1, _, _ := procSCardSetAttrib.Call(card, uintptr(attrId), p, uintptr(len(val)))
	runtime.KeepAlive(val)
	return int32(r1)
}

func scGetTransmitCount(card uintptr) (uint32, int32) {
	if err := procSCardGetTransmitCount.Find(); err != nil {
		return 0, SCARD_E_UNSUPPORTED_FEAT
	}
	var cnt uint32
	r1, _, _ := procSCardGetTransmitCount.Call(card, uintptr(unsafe.Pointer(&cnt)))
	return cnt, int32(r1)
}

func scReadCache(ctx uintptr, cardId []byte, freshness uint32, name string) ([]byte, int32) {
	if len(cardId) != 16 {
		return nil, SCARD_E_INVALID_PARAM
	}
	pName, bufName := utf16Ptr(name)
	var dataLen uint32
	r1, _, _ := procSCardReadCacheW.Call(ctx, uintptr(unsafe.Pointer(&cardId[0])), uintptr(freshness), uintptr(unsafe.Pointer(pName)), 0, uintptr(unsafe.Pointer(&dataLen)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS || dataLen == 0 {
		runtime.KeepAlive(bufName)
		runtime.KeepAlive(cardId)
		return nil, rc
	}
	data := make([]byte, dataLen)
	r1, _, _ = procSCardReadCacheW.Call(ctx, uintptr(unsafe.Pointer(&cardId[0])), uintptr(freshness), uintptr(unsafe.Pointer(pName)), uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&dataLen)))
	runtime.KeepAlive(bufName)
	runtime.KeepAlive(cardId)
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	return data[:dataLen], SCARD_S_SUCCESS
}

func scWriteCache(ctx uintptr, cardId []byte, freshness uint32, name string, data []byte) int32 {
	if len(cardId) != 16 {
		return SCARD_E_INVALID_PARAM
	}
	pName, bufName := utf16Ptr(name)
	var dataPtr uintptr
	if len(data) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}
	r1, _, _ := procSCardWriteCacheW.Call(ctx, uintptr(unsafe.Pointer(&cardId[0])), uintptr(freshness), uintptr(unsafe.Pointer(pName)), dataPtr, uintptr(len(data)))
	runtime.KeepAlive(bufName)
	runtime.KeepAlive(cardId)
	runtime.KeepAlive(data)
	return int32(r1)
}

func scGetDeviceTypeId(ctx uintptr, reader string) (uint32, int32) {
	if err := procSCardGetDeviceTypeIdW.Find(); err != nil {
		return 0, SCARD_E_UNSUPPORTED_FEAT
	}
	p, buf := utf16Ptr(reader)
	var devType uint32
	r1, _, _ := procSCardGetDeviceTypeIdW.Call(ctx, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&devType)))
	runtime.KeepAlive(buf)
	return devType, int32(r1)
}

func scGetReaderDeviceInstanceId(ctx uintptr, reader string) (string, int32) {
	if err := procSCardGetReaderDeviceInstanceIdW.Find(); err != nil {
		return "", SCARD_E_UNSUPPORTED_FEAT
	}
	p, buf := utf16Ptr(reader)
	var cch uint32
	r1, _, _ := procSCardGetReaderDeviceInstanceIdW.Call(ctx, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&cch)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS || cch == 0 {
		runtime.KeepAlive(buf)
		return "", rc
	}
	out := make([]uint16, cch)
	r1, _, _ = procSCardGetReaderDeviceInstanceIdW.Call(ctx, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&cch)))
	runtime.KeepAlive(buf)
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return "", rc
	}
	return syscall.UTF16ToString(out[:cch]), SCARD_S_SUCCESS
}

func scGetReaderIcon(ctx uintptr, reader string) ([]byte, int32) {
	if err := procSCardGetReaderIconW.Find(); err != nil {
		return nil, SCARD_E_UNSUPPORTED_FEAT
	}
	p, buf := utf16Ptr(reader)
	var cb uint32
	r1, _, _ := procSCardGetReaderIconW.Call(ctx, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&cb)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS || cb == 0 {
		runtime.KeepAlive(buf)
		return nil, rc
	}
	out := make([]byte, cb)
	r1, _, _ = procSCardGetReaderIconW.Call(ctx, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&cb)))
	runtime.KeepAlive(buf)
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	return out[:cb], SCARD_S_SUCCESS
}

func scListReadersWithDeviceInstanceId(ctx uintptr, instId string) ([]string, int32) {
	if err := procSCardListReadersWithDevInstanceId.Find(); err != nil {
		return nil, SCARD_E_UNSUPPORTED_FEAT
	}
	p, buf := utf16Ptr(instId)
	var cch uint32
	r1, _, _ := procSCardListReadersWithDevInstanceId.Call(ctx, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&cch)))
	rc := int32(r1)
	if rc != SCARD_S_SUCCESS || cch == 0 {
		runtime.KeepAlive(buf)
		return nil, rc
	}
	out := make([]uint16, cch)
	r1, _, _ = procSCardListReadersWithDevInstanceId.Call(ctx, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&cch)))
	runtime.KeepAlive(buf)
	rc = int32(r1)
	if rc != SCARD_S_SUCCESS {
		return nil, rc
	}
	return decodeMultiSzW(out[:cch]), SCARD_S_SUCCESS
}
