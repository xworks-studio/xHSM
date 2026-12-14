//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type BrokerConfig struct {
	ListenAddr         string
	DiscoveryPort      int
	Token              string
	PinFile            string
	DowngradeExclusive bool
	SafeReset          bool
	MinPinRetries      int
	Verbose            bool
}

type ctxEntry struct {
	id       uint32
	realCtx  uintptr
	owner    *connSession
	cards    map[uint32]*cardEntry
	released bool
}

type cardEntry struct {
	id           uint32
	ctxID        uint32
	realCard     uintptr
	reader       string
	owner        *connSession
	txDepth      int
	disconnected bool
}

type Broker struct {
	cfg             BrokerConfig
	mu              sync.Mutex
	nextID          uint32
	contexts        map[uint32]*ctxEntry
	cards           map[uint32]*cardEntry
	conns           map[net.Conn]struct{}
	pinGuardTripped atomic.Bool
}

func NewBroker(cfg BrokerConfig) *Broker {
	return &Broker{
		cfg:      cfg,
		nextID:   1,
		contexts: make(map[uint32]*ctxEntry),
		cards:    make(map[uint32]*cardEntry),
		conns:    make(map[net.Conn]struct{}),
	}
}

func (b *Broker) CloseAll() {
	b.mu.Lock()
	list := make([]net.Conn, 0, len(b.conns))
	for c := range b.conns {
		list = append(list, c)
	}
	b.mu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

func (b *Broker) allocIDLocked() uint32 {
	id := b.nextID
	b.nextID++
	if b.nextID == 0 {
		b.nextID = 1
	}
	return id
}

func (b *Broker) activeCardsOnReaderLocked(reader string, excludeID uint32) int {
	cnt := 0
	for id, c := range b.cards {
		if id != excludeID && !c.disconnected && c.reader == reader {
			cnt++
		}
	}
	return cnt
}

type connSession struct {
	broker    *Broker
	conn      net.Conn
	peer      string
	vmName    string
	pid       uint32
	authed    bool
	ownedCtxs []uint32
	ownedCard []uint32
}

func (s *connSession) tag() string {
	if s.vmName != "" {
		return fmt.Sprintf("[%s pid=%d %s]", s.vmName, s.pid, s.peer)
	}
	return fmt.Sprintf("[%s]", s.peer)
}

func (s *connSession) cleanup() {
	b := s.broker
	var cardsToClose []*cardEntry
	var ctxsToRelease []*ctxEntry

	b.mu.Lock()
	for _, cid := range s.ownedCard {
		if c, ok := b.cards[cid]; ok && !c.disconnected {
			c.disconnected = true
			delete(b.cards, cid)
			if ctx, ok2 := b.contexts[c.ctxID]; ok2 {
				delete(ctx.cards, cid)
			}
			cardsToClose = append(cardsToClose, c)
		}
	}
	for _, xid := range s.ownedCtxs {
		if ctx, ok := b.contexts[xid]; ok && !ctx.released {
			ctx.released = true
			delete(b.contexts, xid)
			for cid, c := range ctx.cards {
				if !c.disconnected {
					c.disconnected = true
					delete(b.cards, cid)
					cardsToClose = append(cardsToClose, c)
				}
			}
			ctxsToRelease = append(ctxsToRelease, ctx)
		}
	}
	b.mu.Unlock()

	for _, c := range cardsToClose {
		if c.txDepth > 0 {
			log.Printf("%s cleanup: auto-releasing %d orphan transaction(s) on card=%d (%s)", s.tag(), c.txDepth, c.id, c.reader)
			for i := 0; i < c.txDepth; i++ {
				scEndTransaction(c.realCard, SCARD_LEAVE_CARD)
			}
		}
		scDisconnect(c.realCard, SCARD_LEAVE_CARD)
	}
	for _, ctx := range ctxsToRelease {
		scCancel(ctx.realCtx)
		scReleaseContext(ctx.realCtx)
	}
}

func (b *Broker) ServeConn(conn net.Conn) {
	b.mu.Lock()
	b.conns[conn] = struct{}{}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.conns, conn)
		b.mu.Unlock()
		conn.Close()
	}()
	sess := &connSession{
		broker: b,
		conn:   conn,
		peer:   conn.RemoteAddr().String(),
	}
	defer sess.cleanup()

	for {
		op, payload, err := readFrame(conn)
		if err != nil {
			if err != io.EOF && b.cfg.Verbose {
				log.Printf("%s connection closed: %v", sess.tag(), err)
			}
			return
		}
		resp, closeAfter := sess.dispatch(op, payload)
		if err := writeFrame(conn, op, resp); err != nil {
			return
		}
		if closeAfter {
			return
		}
	}
}

func (s *connSession) getCtx(id uint32) (uintptr, bool) {
	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	if c, ok := s.broker.contexts[id]; ok && !c.released {
		return c.realCtx, true
	}
	return 0, false
}

func (s *connSession) getCard(id uint32) (*cardEntry, bool) {
	s.broker.mu.Lock()
	defer s.broker.mu.Unlock()
	if c, ok := s.broker.cards[id]; ok && !c.disconnected {
		return c, true
	}
	return nil, false
}

func (s *connSession) dispatch(op uint16, payload []byte) ([]byte, bool) {
	r := NewReader(payload)
	var w Writer

	if !s.authed {
		if op != OpAuth {
			w.WriteI32(SCARD_E_NO_ACCESS)
			return w.Bytes(), true
		}
		tok, e1 := r.ReadString()
		vmName, e2 := r.ReadString()
		pid, e3 := r.ReadU32()
		if e1 != nil || e2 != nil || e3 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), true
		}
		if s.broker.cfg.Token != "" && tok != s.broker.cfg.Token {
			log.Printf("[%s] AUTH FAILED from vm=%q pid=%d", s.peer, vmName, pid)
			w.WriteI32(SCARD_E_NO_ACCESS)
			return w.Bytes(), true
		}
		s.authed = true
		s.vmName = vmName
		s.pid = pid
		if s.broker.cfg.Verbose {
			log.Printf("%s authenticated", s.tag())
		}
		w.WriteI32(SCARD_S_SUCCESS)
		return w.Bytes(), false
	}

	switch op {
	case OpEstablishContext:
		scope, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		realCtx, rc := scEstablishContext(scope)
		var id uint32
		if rc == SCARD_S_SUCCESS {
			s.broker.mu.Lock()
			id = s.broker.allocIDLocked()
			s.broker.contexts[id] = &ctxEntry{id: id, realCtx: realCtx, owner: s, cards: make(map[uint32]*cardEntry)}
			s.ownedCtxs = append(s.ownedCtxs, id)
			s.broker.mu.Unlock()
			log.Printf("%s EstablishContext -> ctx=%d", s.tag(), id)
		}
		w.WriteI32(rc)
		w.WriteU32(id)

	case OpReleaseContext:
		id, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), false
		}
		var realCtx uintptr
		var found bool
		s.broker.mu.Lock()
		if ctx, ok := s.broker.contexts[id]; ok && !ctx.released {
			ctx.released = true
			delete(s.broker.contexts, id)
			realCtx = ctx.realCtx
			found = true
		}
		s.broker.mu.Unlock()
		if !found {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), false
		}
		rc := scReleaseContext(realCtx)
		if s.broker.cfg.Verbose {
			log.Printf("%s ReleaseContext ctx=%d rc=0x%x", s.tag(), id, uint32(rc))
		}
		w.WriteI32(rc)

	case OpCancel:
		id, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), true
		}
		realCtx, ok := s.getCtx(id)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), true
		}
		rc := scCancel(realCtx)
		if s.broker.cfg.Verbose {
			log.Printf("%s Cancel ctx=%d rc=0x%x", s.tag(), id, uint32(rc))
		}
		w.WriteI32(rc)
		return w.Bytes(), true

	case OpIsValidContext:
		id, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(id)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), false
		}
		w.WriteI32(scIsValidContext(realCtx))

	case OpListReaders:
		id, e1 := r.ReadU32()
		groups, hasGroups, e2 := r.ReadOptStringList()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteOptStringList(nil, false)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(id)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteOptStringList(nil, false)
			return w.Bytes(), false
		}
		readers, rc := scListReaders(realCtx, groups, hasGroups)
		w.WriteI32(rc)
		w.WriteOptStringList(readers, rc == SCARD_S_SUCCESS)

	case OpListReaderGroups:
		id, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteOptStringList(nil, false)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(id)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteOptStringList(nil, false)
			return w.Bytes(), false
		}
		groups, rc := scListReaderGroups(realCtx)
		w.WriteI32(rc)
		w.WriteOptStringList(groups, rc == SCARD_S_SUCCESS)

	case OpGetStatusChange:
		id, e1 := r.ReadU32()
		timeout, e2 := r.ReadU32()
		cnt, e3 := r.ReadU32()
		if e1 != nil || e2 != nil || e3 != nil || cnt > 256 {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			return w.Bytes(), true
		}
		items := make([]statusChangeReqItem, cnt)
		for i := uint32(0); i < cnt; i++ {
			name, a := r.ReadString()
			st, b := r.ReadU32()
			atr, c := r.ReadBytes()
			if a != nil || b != nil || c != nil {
				w.WriteI32(SCARD_E_INVALID_PARAM)
				w.WriteU32(0)
				return w.Bytes(), true
			}
			items[i] = statusChangeReqItem{reader: name, curState: st, atr: atr}
		}
		realCtx, ok := s.getCtx(id)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteU32(0)
			return w.Bytes(), true
		}
		res, rc := scGetStatusChange(realCtx, timeout, items)
		w.WriteI32(rc)
		if rc == SCARD_S_SUCCESS {
			w.WriteU32(uint32(len(res)))
			for _, it := range res {
				w.WriteU32(it.eventState)
				w.WriteBytes(it.atr)
			}
		} else {
			w.WriteU32(0)
		}
		return w.Bytes(), true

	case OpConnect:
		ctxID, e1 := r.ReadU32()
		reader, e2 := r.ReadString()
		shareMode, e3 := r.ReadU32()
		prefProto, e4 := r.ReadU32()
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(ctxID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteU32(0)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		if s.broker.cfg.DowngradeExclusive && shareMode == SCARD_SHARE_EXCLUSIVE {
			shareMode = SCARD_SHARE_SHARED
		}
		realCard, activeProto, rc := scConnect(realCtx, reader, shareMode, prefProto)
		var cardID uint32
		if rc == SCARD_S_SUCCESS {
			s.broker.mu.Lock()
			if ctx, ok := s.broker.contexts[ctxID]; ok && !ctx.released {
				cardID = s.broker.allocIDLocked()
				ce := &cardEntry{id: cardID, ctxID: ctxID, realCard: realCard, reader: reader, owner: s}
				s.broker.cards[cardID] = ce
				ctx.cards[cardID] = ce
				s.ownedCard = append(s.ownedCard, cardID)
			} else {
				rc = SCARD_E_INVALID_HANDLE
			}
			s.broker.mu.Unlock()
			if rc != SCARD_S_SUCCESS {
				scDisconnect(realCard, SCARD_LEAVE_CARD)
			} else {
				log.Printf("%s Connect(%q) -> card=%d proto=%d", s.tag(), reader, cardID, activeProto)
			}
		}
		w.WriteI32(rc)
		w.WriteU32(cardID)
		w.WriteU32(activeProto)

	case OpReconnect:
		cardID, e1 := r.ReadU32()
		shareMode, e2 := r.ReadU32()
		prefProto, e3 := r.ReadU32()
		initDisp, e4 := r.ReadU32()
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		if s.broker.cfg.DowngradeExclusive && shareMode == SCARD_SHARE_EXCLUSIVE {
			shareMode = SCARD_SHARE_SHARED
		}
		if s.broker.cfg.SafeReset && (initDisp == SCARD_RESET_CARD || initDisp == SCARD_UNPOWER_CARD) {
			s.broker.mu.Lock()
			others := s.broker.activeCardsOnReaderLocked(ce.reader, ce.id)
			s.broker.mu.Unlock()
			if others > 0 {
				initDisp = SCARD_LEAVE_CARD
			}
		}
		active, rc := scReconnect(ce.realCard, shareMode, prefProto, initDisp)
		w.WriteI32(rc)
		w.WriteU32(active)

	case OpDisconnect:
		cardID, e1 := r.ReadU32()
		disp, e2 := r.ReadU32()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), false
		}
		var ce *cardEntry
		var others int
		s.broker.mu.Lock()
		if c, ok := s.broker.cards[cardID]; ok && !c.disconnected {
			others = s.broker.activeCardsOnReaderLocked(c.reader, c.id)
			c.disconnected = true
			delete(s.broker.cards, cardID)
			if ctx, ok2 := s.broker.contexts[c.ctxID]; ok2 {
				delete(ctx.cards, cardID)
			}
			ce = c
		}
		s.broker.mu.Unlock()
		if ce == nil {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), false
		}
		if s.broker.cfg.SafeReset && others > 0 && (disp == SCARD_RESET_CARD || disp == SCARD_UNPOWER_CARD) {
			disp = SCARD_LEAVE_CARD
		}
		rc := scDisconnect(ce.realCard, disp)
		if s.broker.cfg.Verbose {
			log.Printf("%s Disconnect card=%d rc=0x%x", s.tag(), cardID, uint32(rc))
		}
		w.WriteI32(rc)
		return w.Bytes(), true

	case OpBeginTransaction:
		cardID, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), false
		}
		rc := scBeginTransaction(ce.realCard)
		if rc == SCARD_S_SUCCESS {
			s.broker.mu.Lock()
			ce.txDepth++
			s.broker.mu.Unlock()
		}
		w.WriteI32(rc)

	case OpEndTransaction:
		cardID, e1 := r.ReadU32()
		disp, e2 := r.ReadU32()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), false
		}
		if s.broker.cfg.SafeReset && (disp == SCARD_RESET_CARD || disp == SCARD_UNPOWER_CARD) {
			s.broker.mu.Lock()
			others := s.broker.activeCardsOnReaderLocked(ce.reader, ce.id)
			s.broker.mu.Unlock()
			if others > 0 {
				disp = SCARD_LEAVE_CARD
			}
		}
		rc := scEndTransaction(ce.realCard, disp)
		if rc == SCARD_S_SUCCESS {
			s.broker.mu.Lock()
			if ce.txDepth > 0 {
				ce.txDepth--
			}
			s.broker.mu.Unlock()
		}
		w.WriteI32(rc)

	case OpTransmit:
		cardID, e1 := r.ReadU32()
		sendProto, e2 := r.ReadU32()
		sendExtra, e3 := r.ReadBytes()
		sendBuf, e4 := r.ReadBytes()
		hasRecvPci, e5 := r.ReadU8()
		maxRecv, e6 := r.ReadU32()
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			w.WriteBytes(nil)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteU32(0)
			w.WriteBytes(nil)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		isVerifyPin := len(sendBuf) >= 4 && sendBuf[1] == 0x20
		if isVerifyPin && s.broker.cfg.MinPinRetries > 0 && s.broker.pinGuardTripped.Load() {
			log.Printf("%s BLOCKED VERIFY PIN APDU: FIPS PIN circuit breaker is tripped!", s.tag())
			w.WriteI32(SCARD_E_NO_ACCESS)
			w.WriteU32(0)
			w.WriteBytes(nil)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		recvProto, recvExtra, recvBuf, rc := scTransmit(ce.realCard, sendProto, sendExtra, sendBuf, hasRecvPci != 0, maxRecv)
		if rc == SCARD_S_SUCCESS && isVerifyPin && len(recvBuf) >= 2 {
			sw1 := recvBuf[len(recvBuf)-2]
			sw2 := recvBuf[len(recvBuf)-1]
			if sw1 == 0x63 && (sw2&0xF0) == 0xC0 {
				rem := int(sw2 & 0x0F)
				log.Printf("%s WARNING: VERIFY PIN failed (SW=63%02X), remaining retries=%d", s.tag(), sw2, rem)
				if s.broker.cfg.MinPinRetries > 0 && rem <= s.broker.cfg.MinPinRetries {
					s.broker.pinGuardTripped.Store(true)
					log.Printf("%s CRITICAL: FIPS PIN CIRCUIT BREAKER TRIPPED (remaining=%d <= %d)! Run 'xhsm host restart' after fixing PIN.", s.tag(), rem, s.broker.cfg.MinPinRetries)
				}
			}
		}
		w.WriteI32(rc)
		w.WriteU32(recvProto)
		w.WriteBytes(recvExtra)
		w.WriteBytes(recvBuf)

	case OpControl:
		cardID, e1 := r.ReadU32()
		code, e2 := r.ReadU32()
		inBuf, e3 := r.ReadBytes()
		maxOut, e4 := r.ReadU32()
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		outBuf, rc := scControl(ce.realCard, code, inBuf, maxOut)
		w.WriteI32(rc)
		w.WriteBytes(outBuf)

	case OpStatus:
		cardID, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteOptStringList(nil, false)
			w.WriteU32(0)
			w.WriteU32(0)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteOptStringList(nil, false)
			w.WriteU32(0)
			w.WriteU32(0)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		names, state, proto, atr, rc := scStatus(ce.realCard)
		w.WriteI32(rc)
		w.WriteOptStringList(names, rc == SCARD_S_SUCCESS)
		w.WriteU32(state)
		w.WriteU32(proto)
		w.WriteBytes(atr)

	case OpState:
		cardID, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			w.WriteU32(0)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteU32(0)
			w.WriteU32(0)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		state, proto, atr, rc := scState(ce.realCard)
		w.WriteI32(rc)
		w.WriteU32(state)
		w.WriteU32(proto)
		w.WriteBytes(atr)

	case OpGetAttrib:
		cardID, e1 := r.ReadU32()
		attrID, e2 := r.ReadU32()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		val, rc := scGetAttrib(ce.realCard, attrID)
		w.WriteI32(rc)
		w.WriteBytes(val)

	case OpSetAttrib:
		cardID, e1 := r.ReadU32()
		attrID, e2 := r.ReadU32()
		val, e3 := r.ReadBytes()
		if e1 != nil || e2 != nil || e3 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), false
		}
		w.WriteI32(scSetAttrib(ce.realCard, attrID, val))

	case OpGetTransmitCount:
		cardID, err := r.ReadU32()
		if err != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		ce, ok := s.getCard(cardID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		cnt, rc := scGetTransmitCount(ce.realCard)
		w.WriteI32(rc)
		w.WriteU32(cnt)

	case OpReadCache:
		ctxID, e1 := r.ReadU32()
		cardID16, e2 := r.ReadBytes()
		fresh, e3 := r.ReadU32()
		name, e4 := r.ReadString()
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(ctxID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		data, rc := scReadCache(realCtx, cardID16, fresh, name)
		w.WriteI32(rc)
		w.WriteBytes(data)

	case OpWriteCache:
		ctxID, e1 := r.ReadU32()
		cardID16, e2 := r.ReadBytes()
		fresh, e3 := r.ReadU32()
		name, e4 := r.ReadString()
		data, e5 := r.ReadBytes()
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(ctxID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			return w.Bytes(), false
		}
		w.WriteI32(scWriteCache(realCtx, cardID16, fresh, name, data))

	case OpGetDeviceTypeId:
		ctxID, e1 := r.ReadU32()
		reader, e2 := r.ReadString()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(ctxID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteU32(0)
			return w.Bytes(), false
		}
		dt, rc := scGetDeviceTypeId(realCtx, reader)
		w.WriteI32(rc)
		w.WriteU32(dt)

	case OpGetReaderDeviceInstanceId:
		ctxID, e1 := r.ReadU32()
		reader, e2 := r.ReadString()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteString("")
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(ctxID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteString("")
			return w.Bytes(), false
		}
		inst, rc := scGetReaderDeviceInstanceId(realCtx, reader)
		w.WriteI32(rc)
		w.WriteString(inst)

	case OpGetReaderIcon:
		ctxID, e1 := r.ReadU32()
		reader, e2 := r.ReadString()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(ctxID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteBytes(nil)
			return w.Bytes(), false
		}
		icon, rc := scGetReaderIcon(realCtx, reader)
		w.WriteI32(rc)
		w.WriteBytes(icon)

	case OpListReadersWithDeviceInstanceId:
		ctxID, e1 := r.ReadU32()
		inst, e2 := r.ReadString()
		if e1 != nil || e2 != nil {
			w.WriteI32(SCARD_E_INVALID_PARAM)
			w.WriteOptStringList(nil, false)
			return w.Bytes(), false
		}
		realCtx, ok := s.getCtx(ctxID)
		if !ok {
			w.WriteI32(SCARD_E_INVALID_HANDLE)
			w.WriteOptStringList(nil, false)
			return w.Bytes(), false
		}
		readers, rc := scListReadersWithDeviceInstanceId(realCtx, inst)
		w.WriteI32(rc)
		w.WriteOptStringList(readers, rc == SCARD_S_SUCCESS)

	case OpGetPin:
		if s.broker.cfg.MinPinRetries > 0 && s.broker.pinGuardTripped.Load() {
			log.Printf("%s BLOCKED OP_GET_PIN: FIPS PIN circuit breaker is tripped!", s.tag())
			w.WriteI32(SCARD_E_NO_ACCESS)
			w.WriteString("")
			return w.Bytes(), true
		}
		pin, ok, err := loadHostPin(s.broker.cfg.PinFile)
		if err != nil {
			log.Printf("%s OP_GET_PIN failed to decrypt host PIN: %v", s.tag(), err)
			w.WriteI32(SCARD_E_NO_ACCESS)
			w.WriteString("")
			return w.Bytes(), true
		}
		if !ok {
			if s.broker.cfg.Verbose {
				log.Printf("%s OP_GET_PIN: host PIN distribution is disabled", s.tag())
			}
			w.WriteI32(SCARD_E_NO_ACCESS)
			w.WriteString("")
			return w.Bytes(), true
		}
		log.Printf("%s OP_GET_PIN: served Token PIN for client auto-fill", s.tag())
		w.WriteI32(SCARD_S_SUCCESS)
		w.WriteString(pin)
		return w.Bytes(), true

	default:
		w.WriteI32(SCARD_E_UNSUPPORTED_FEAT)
	}

	return w.Bytes(), false
}

func runBroker(cfg BrokerConfig, stopCh <-chan struct{}) error {
	lc := net.ListenConfig{KeepAlive: 5 * time.Second}
	ln, err := lc.Listen(context.Background(), "tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}

	log.Printf("xhsm host listening on %s (downgrade-exclusive=%v, safe-reset=%v, min-pin-retries=%d)",
		cfg.ListenAddr, cfg.DowngradeExclusive, cfg.SafeReset, cfg.MinPinRetries)

	var discConn *net.UDPConn
	if cfg.DiscoveryPort > 0 {
		tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)
		discConn, err = startDiscoveryResponder(cfg.DiscoveryPort, tcpPort, cfg.Token, cfg.Verbose)
		if err != nil {
			log.Printf("WARNING: Failed to start UDP discovery on port %d: %v", cfg.DiscoveryPort, err)
		}
	}

	// Non-blocking host WinSCard self-check
	go func() {
		for attempt := 0; attempt < 5; attempt++ {
			if ctx, rc := scEstablishContext(2); rc == SCARD_S_SUCCESS {
				readers, rrc := scListReaders(ctx, nil, false)
				if rrc == SCARD_S_SUCCESS && len(readers) > 0 {
					log.Printf("Host WinSCard OK. Detected %d reader(s):", len(readers))
					for i, r := range readers {
						log.Printf("  [%d] %s", i, r)
					}
				} else {
					log.Printf("Host WinSCard OK, currently no readers detected (rc=0x%x). Waiting for token insertion...", uint32(rrc))
				}
				scReleaseContext(ctx)
				return
			} else if attempt == 4 {
				log.Printf("WARNING: Host SCardEstablishContext failed (rc=0x%x). Ensure 'SCardSvr' is running and XHSMHost runs in Session 0 (not blocked by RDP).", uint32(rc))
				return
			}
			select {
			case <-stopCh:
				return
			case <-time.After(1 * time.Second):
			}
		}
	}()

	broker := NewBroker(cfg)
	var wg sync.WaitGroup

	go func() {
		<-stopCh
		log.Printf("Stopping xhsm host...")
		if discConn != nil {
			_ = discConn.Close()
		}
		_ = ln.Close()
		broker.CloseAll()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				wg.Wait()
				log.Printf("xhsm host stopped cleanly.")
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			log.Printf("Accept error: %v", err)
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(5 * time.Second)
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			broker.ServeConn(c)
		}(conn)
	}
}
