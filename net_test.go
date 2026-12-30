package qotp

import (
	"context"
	"errors"
	"fmt"
	"github.com/stretchr/testify/require"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

// =============================================================================
// MOCK NETWORK IMPLEMENTATION FOR TESTING
// =============================================================================

// withNetworkConn makes a listener use a socket of the test
func withNetworkConn(c networkConn) ListenFunc {
	return func(o *listenOption) error { o.localConn = c; return nil }
}

// ConnPair represents a pair of connected networkConn implementations
type ConnPair struct {
	Conn1 *PairedConn
	Conn2 *PairedConn
}

// PairedConn implements the networkConn interface and connects to a partner
type PairedConn struct {
	localAddr string
	partner   *PairedConn

	// Write buffer
	writeQueue   []packetData
	writeQueueMu sync.Mutex

	// Read buffer
	readQueue   []packetData
	readQueueMu sync.Mutex

	latencyNano uint64 // One-way latency in nanoseconds
	bandwidth   uint64 // Bandwidth in bytes per second (0 = unlimited)
	localTime   uint64

	closed bool
}

// packetData represents a UDP packet
type packetData struct {
	data        []byte
	arrivalTime uint64
}

// NewConnPair creates a pair of connected networkConn implementations
func NewConnPair(addr1 string, addr2 string) *ConnPair {
	conn1 := newPairedConn(addr1)
	conn2 := newPairedConn(addr2)

	conn1.bandwidth = 10000 // 10KB/s
	conn2.bandwidth = 10000 // 10KB/s

	// Connect the two connections
	conn1.partner = conn2
	conn2.partner = conn1

	return &ConnPair{
		Conn1: conn1,
		Conn2: conn2,
	}
}

// NewMockNetworkPair creates a ConnPair with default addresses for use in tests
func NewMockNetworkPair() *ConnPair {
	return NewConnPair("alice", "bob")
}

func (c *ConnPair) senderToRecipient(sequence ...int) (n int, err error) {
	return c.Conn1.copyData(sequence...)
}

func (c *ConnPair) senderToRecipientAll() (n int, err error) {
	return c.Conn1.copyData()
}

func (c *ConnPair) recipientToSenderAll() (n int, err error) {
	return c.Conn2.copyData()
}

func (c *ConnPair) recipientToSender(sequence ...int) (n int, err error) {
	return c.Conn2.copyData(sequence...)
}

func (c *ConnPair) dropSender(indices ...int) error {
	return c.Conn1.dropData(indices...)
}

func (c *ConnPair) dropReceiver(indices ...int) error {
	return c.Conn2.dropData(indices...)
}

func (c *ConnPair) nrOutgoingPacketsSender() int {
	return len(c.Conn1.writeQueue)
}

func (c *ConnPair) nrOutgoingPacketsReceiver() int {
	return len(c.Conn2.writeQueue)
}

func (c *ConnPair) nrIncomingPacketsRecipient() int {
	return len(c.Conn2.readQueue)
}

func (c *ConnPair) nrIncomingPacketsSender() int {
	return len(c.Conn1.readQueue)
}

// newPairedConn creates a new PairedConn instance
func newPairedConn(localAddr string) *PairedConn {
	return &PairedConn{
		localAddr:  localAddr,
		writeQueue: make([]packetData, 0),
		readQueue:  make([]packetData, 0),
	}
}

// ReadFromUDPAddrPort reads data from the read queue. The returned elapsed
// duration is the simulated blocking time: how long the caller waited from
// its entry localTime until the packet's arrival (or the full timeout).
func (p *PairedConn) ReadFromUDPAddrPort(buf []byte, timeoutNano uint64, nowNano uint64) (int, netip.AddrPort, netip.Addr, uint64, error) {
	if p.isClosed() {
		return 0, netip.AddrPort{}, netip.Addr{}, 0, errors.New("connection closed")
	}

	p.readQueueMu.Lock()
	defer p.readQueueMu.Unlock()

	entryTime := p.localTime

	if len(p.readQueue) == 0 {
		p.localTime += timeoutNano
		return 0, netip.AddrPort{}, netip.Addr{}, timeoutNano, nil
	}

	packet := p.readQueue[0]

	timeUntilPacket := packet.arrivalTime - p.localTime
	if packet.arrivalTime < p.localTime || timeUntilPacket <= timeoutNano {
		p.localTime = packet.arrivalTime
		p.readQueue = p.readQueue[1:]
		n := copy(buf, packet.data)
		elapsed := uint64(0)
		if packet.arrivalTime > entryTime {
			elapsed = packet.arrivalTime - entryTime
		}
		return n, netip.AddrPort{}, netip.Addr{}, elapsed, nil
	} else {
		p.localTime += timeoutNano
		return 0, netip.AddrPort{}, netip.Addr{}, timeoutNano, nil
	}
}

// TimeoutReadNow cancels any pending read operation
func (p *PairedConn) TimeoutReadNow() error {
	return nil
}

// WriteToUDPAddrPort queues the packet for the partner; bandwidth shapes
// its arrival time.
func (p *PairedConn) WriteToUDPAddrPort(b []byte, remoteAddr netip.AddrPort, _ netip.Addr, nowNano uint64) error {
	if p.isClosed() {
		return errors.New("connection closed")
	}

	dataCopy := make([]byte, len(b))
	copy(dataCopy, b)

	transmissionNano := uint64(0)
	if p.bandwidth > 0 {
		transmissionNano = (uint64(len(b)) * secondNano) / p.bandwidth
	}

	p.writeQueueMu.Lock()
	p.writeQueue = append(p.writeQueue, packetData{
		data:        dataCopy,
		arrivalTime: p.localTime + p.latencyNano + transmissionNano,
	})
	p.writeQueueMu.Unlock()

	p.localTime += transmissionNano
	return nil
}

func (p *PairedConn) copyData(indices ...int) (int, error) {
	if p.isClosed() || p.partner == nil || p.partner.isClosed() {
		return 0, errors.New("connection or partner unavailable")
	}

	p.writeQueueMu.Lock()
	defer p.writeQueueMu.Unlock()

	if len(p.writeQueue) == 0 {
		return 0, nil
	}

	// No arguments: copy all packets
	if len(indices) == 0 {
		totalBytes := 0
		for _, pkt := range p.writeQueue {
			totalBytes += len(pkt.data)
		}

		p.partner.readQueueMu.Lock()
		p.partner.readQueue = append(p.partner.readQueue, p.writeQueue...)
		p.partner.readQueueMu.Unlock()

		p.writeQueue = nil
		return totalBytes, nil
	}

	// With arguments: use absolute indices (all positive)
	totalBytes := 0
	maxIdx := -1

	for _, idx := range indices {
		if idx < 0 || idx >= len(p.writeQueue) {
			continue // Skip invalid indices
		}

		if idx > maxIdx {
			maxIdx = idx
		}

		pkt := p.writeQueue[idx]
		totalBytes += len(pkt.data)

		p.partner.readQueueMu.Lock()
		p.partner.readQueue = append(p.partner.readQueue, pkt)
		p.partner.readQueueMu.Unlock()
	}

	// Remove processed packets up to maxIdx
	if maxIdx >= 0 && maxIdx < len(p.writeQueue) {
		p.writeQueue = p.writeQueue[maxIdx+1:]
	} else if maxIdx >= len(p.writeQueue)-1 {
		p.writeQueue = nil
	}

	return totalBytes, nil
}

func (p *PairedConn) dropData(indices ...int) error {
	if p.isClosed() {
		return errors.New("connection closed")
	}

	p.writeQueueMu.Lock()
	defer p.writeQueueMu.Unlock()

	if len(p.writeQueue) == 0 {
		return nil
	}

	// No arguments: drop all packets
	if len(indices) == 0 {
		p.writeQueue = nil
		return nil
	}

	// With arguments: drop specific indices
	// Create a set of indices to drop
	toDrop := make(map[int]bool)
	for _, idx := range indices {
		if idx >= 0 && idx < len(p.writeQueue) {
			toDrop[idx] = true
		}
	}

	// Keep only packets that are not dropped
	newQueue := make([]packetData, 0, len(p.writeQueue)-len(toDrop))
	for i, pkt := range p.writeQueue {
		if !toDrop[i] {
			newQueue = append(newQueue, pkt)
		}
	}
	p.writeQueue = newQueue

	return nil
}

// Close closes the connection
func (p *PairedConn) Close() error {
	if p.closed {
		return errors.New("connection already closed")
	}

	p.closed = true
	return nil
}

// LocalAddrString returns the local address
func (p *PairedConn) LocalAddrString() string {
	// Format the address as local→remote
	if p.partner != nil {
		return p.localAddr + "→" + p.partner.localAddr
	}
	return p.localAddr + "→?"
}

// Helper method to check if connection is closed
func (p *PairedConn) isClosed() bool {
	return p.closed
}

// =============================================================================
// CONNPAIR TESTS
// =============================================================================

func TestNet_NewConnPair(t *testing.T) {
	connPair := NewConnPair("addr1", "addr2")

	assert.NotNil(t, connPair)
	assert.NotNil(t, connPair.Conn1)
	assert.NotNil(t, connPair.Conn2)
}

func TestNet_NewConnPair_ProperlyLinked(t *testing.T) {
	connPair := NewConnPair("addr1", "addr2")

	assert.Equal(t, "addr1", connPair.Conn1.localAddr)
	assert.Equal(t, "addr2", connPair.Conn2.localAddr)
	assert.Equal(t, connPair.Conn2, connPair.Conn1.partner)
	assert.Equal(t, connPair.Conn1, connPair.Conn2.partner)
}

func TestNet_NewMockNetworkPair(t *testing.T) {
	connPair := NewMockNetworkPair()

	assert.NotNil(t, connPair)
	assert.NotNil(t, connPair.Conn1)
	assert.NotNil(t, connPair.Conn2)
}

// =============================================================================
// BIDIRECTIONAL COMMUNICATION TESTS
// =============================================================================

func TestNet_BidirectionalCommunication(t *testing.T) {
	connPair := NewConnPair("endpoint1", "endpoint2")
	endpoint1 := connPair.Conn1
	endpoint2 := connPair.Conn2

	dataFromEndpoint1 := []byte("message from endpoint 1")
	dataFromEndpoint2 := []byte("response from endpoint 2")

	// Endpoint1 -> Endpoint2
	err := endpoint1.WriteToUDPAddrPort(dataFromEndpoint1, netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)

	_, err = connPair.senderToRecipient(0)
	assert.NoError(t, err)

	buffer := make([]byte, 100)
	n, _, _, _, err := endpoint2.ReadFromUDPAddrPort(buffer, 10*secondNano, 0)
	assert.NoError(t, err)
	assert.Equal(t, len(dataFromEndpoint1), n)

	// Endpoint2 -> Endpoint1
	err = endpoint2.WriteToUDPAddrPort(dataFromEndpoint2, netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)

	_, err = connPair.recipientToSender(0)
	assert.NoError(t, err)

	n, _, _, _, err = endpoint1.ReadFromUDPAddrPort(buffer, 10*secondNano, 0)
	assert.NoError(t, err)
	assert.Equal(t, len(dataFromEndpoint2), n)
}

// =============================================================================
// LOCAL TIME TESTS
// =============================================================================

func TestNet_LocalTime_WriteAdvances(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	sender := connPair.Conn1

	initialTime := sender.localTime
	testData := []byte("test")

	err := sender.WriteToUDPAddrPort(testData, netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)
	assert.Greater(t, sender.localTime, initialTime)
}

func TestNet_LocalTime_ReadAdvancesToArrival(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	sender := connPair.Conn1
	receiver := connPair.Conn2

	testData := []byte("test")

	err := sender.WriteToUDPAddrPort(testData, netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)

	_, err = connPair.senderToRecipient(0)
	assert.NoError(t, err)

	receiverInitialTime := receiver.localTime
	buffer := make([]byte, 100)
	_, _, _, _, err = receiver.ReadFromUDPAddrPort(buffer, 10*secondNano, 0)
	assert.NoError(t, err)
	assert.Greater(t, receiver.localTime, receiverInitialTime)
}

func TestNet_LocalTime_TimeoutAdvances(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	receiver := connPair.Conn2

	initialTime := receiver.localTime
	timeout := uint64(5 * secondNano)

	buffer := make([]byte, 100)
	n, _, _, _, err := receiver.ReadFromUDPAddrPort(buffer, timeout, 0)
	assert.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Equal(t, initialTime+timeout, receiver.localTime)
}

// =============================================================================
// CONNECTION CLOSE TESTS
// =============================================================================

func TestNet_Write_ToClosedConnection(t *testing.T) {
	connPair := NewConnPair("conn1", "conn2")
	conn1 := connPair.Conn1

	err := conn1.Close()
	assert.NoError(t, err)

	err = conn1.WriteToUDPAddrPort([]byte("test data"), netip.AddrPort{}, netip.Addr{}, 0)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "closed")
}

func TestNet_Read_FromClosedConnection(t *testing.T) {
	connPair := NewConnPair("conn1", "conn2")
	conn := connPair.Conn1

	err := conn.Close()
	assert.NoError(t, err)

	buffer := make([]byte, 100)
	_, _, _, _, err = conn.ReadFromUDPAddrPort(buffer, 0, 0)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "connection closed")
}

func TestNet_Close_Twice(t *testing.T) {
	connPair := NewConnPair("conn1", "conn2")
	conn := connPair.Conn1

	err := conn.Close()
	assert.NoError(t, err)

	err = conn.Close()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "already closed")
}

// =============================================================================
// MULTIPLE WRITE TESTS
// =============================================================================

func TestNet_MultipleWrites_InOrder(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	sender := connPair.Conn1
	receiver := connPair.Conn2

	messages := [][]byte{
		[]byte("message 1"),
		[]byte("message 2"),
		[]byte("message 3"),
	}

	for _, msg := range messages {
		err := sender.WriteToUDPAddrPort(msg, netip.AddrPort{}, netip.Addr{}, 0)
		assert.NoError(t, err)
	}

	_, err := connPair.senderToRecipient(0, 1, 2)
	assert.NoError(t, err)

	buffer := make([]byte, 100)
	for _, expectedMsg := range messages {
		n, _, _, _, err := receiver.ReadFromUDPAddrPort(buffer, minDeadline, receiver.localTime)
		assert.NoError(t, err)
		assert.Equal(t, len(expectedMsg), n)
		assert.Equal(t, expectedMsg, buffer[:n])
	}
}

// =============================================================================
// LOCAL ADDR STRING TESTS
// =============================================================================

func TestNet_LocalAddrString(t *testing.T) {
	connPair := NewConnPair("addr1", "addr2")

	assert.Equal(t, "addr1→addr2", connPair.Conn1.LocalAddrString())
	assert.Equal(t, "addr2→addr1", connPair.Conn2.LocalAddrString())
}

func TestNet_LocalAddrString_NoPartner(t *testing.T) {
	conn := newPairedConn("lonely")
	assert.Equal(t, "lonely→?", conn.LocalAddrString())
}

// =============================================================================
// DROP DATA TESTS
// =============================================================================

func TestNet_Drop_SpecificPacket(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	sender := connPair.Conn1
	receiver := connPair.Conn2

	testData1 := []byte("packet 1")
	testData2 := []byte("packet 2")

	err := sender.WriteToUDPAddrPort(testData1, netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)

	err = sender.WriteToUDPAddrPort(testData2, netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)

	// Drop packet 1, deliver packet 0
	err = connPair.dropSender(1)
	assert.NoError(t, err)

	_, err = connPair.senderToRecipient(0)
	assert.NoError(t, err)

	// Should only receive packet 1
	buffer := make([]byte, 100)
	n, _, _, _, err := receiver.ReadFromUDPAddrPort(buffer, minDeadline, receiver.localTime)
	assert.NoError(t, err)
	assert.Equal(t, len(testData1), n)
	assert.Equal(t, testData1, buffer[:n])

	// No more data
	n, _, _, _, err = receiver.ReadFromUDPAddrPort(buffer, minDeadline, receiver.localTime)
	assert.NoError(t, err)
	assert.Equal(t, 0, n)
}

func TestNet_Drop_MultiplePackets(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	sender := connPair.Conn1

	packets := [][]byte{
		[]byte("packet 0"),
		[]byte("packet 1"),
		[]byte("packet 2"),
		[]byte("packet 3"),
	}

	for _, pkt := range packets {
		err := sender.WriteToUDPAddrPort(pkt, netip.AddrPort{}, netip.Addr{}, 0)
		assert.NoError(t, err)
	}

	// Drop packets 0 and 2
	err := connPair.dropSender(0, 2)
	assert.NoError(t, err)

	// Deliver remaining (now at indices 0 and 1)
	_, err = connPair.senderToRecipient(0, 1)
	assert.NoError(t, err)

	buffer := make([]byte, 100)

	n, _, _, _, _ := connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[1], buffer[:n])

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[3], buffer[:n])

	// No more packets
	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, 0, n)
}

func TestNet_Drop_AllPackets(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	sender := connPair.Conn1

	err := sender.WriteToUDPAddrPort([]byte("packet"), netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)

	// Drop all (no indices)
	err = connPair.dropSender()
	assert.NoError(t, err)

	assert.Equal(t, 0, connPair.nrOutgoingPacketsSender())
}

func TestNet_Drop_EmptyQueue(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")

	err := connPair.dropSender(0)
	assert.NoError(t, err)
}

func TestNet_Drop_ClosedConnection(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	connPair.Conn1.Close()

	err := connPair.dropSender(0)
	assert.Error(t, err)
}

// =============================================================================
// LATENCY AND ARRIVAL TIME TESTS
// =============================================================================

func TestNet_PacketArrivesAfterTimeout(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	sender := connPair.Conn1
	receiver := connPair.Conn2

	// Send packet with high latency
	sender.latencyNano = 10 * secondNano
	err := sender.WriteToUDPAddrPort([]byte("late packet"), netip.AddrPort{}, netip.Addr{}, 0)
	assert.NoError(t, err)

	_, err = connPair.senderToRecipient(0)
	assert.NoError(t, err)

	// Try to read with short timeout
	buffer := make([]byte, 100)
	n, _, _, _, err := receiver.ReadFromUDPAddrPort(buffer, 1*secondNano, 0)
	assert.NoError(t, err)
	assert.Equal(t, 0, n)

	// Now read with sufficient timeout
	n, _, _, _, err = receiver.ReadFromUDPAddrPort(buffer, 20*secondNano, 0)
	assert.NoError(t, err)
	assert.Greater(t, n, 0)
}

// =============================================================================
// COPY DATA TESTS
// =============================================================================

func TestNet_CopyData_All(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")

	packets := [][]byte{
		[]byte("packet 0"),
		[]byte("packet 1"),
		[]byte("packet 2"),
		[]byte("packet 3"),
	}

	for _, pkt := range packets {
		connPair.Conn1.WriteToUDPAddrPort(pkt, netip.AddrPort{}, netip.Addr{}, 0)
	}

	n, err := connPair.senderToRecipient()
	assert.NoError(t, err)
	assert.Greater(t, n, 0)

	buffer := make([]byte, 100)
	for i := 0; i < 4; i++ {
		n, _, _, _, err := connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
		assert.NoError(t, err)
		assert.Greater(t, n, 0)
	}
}

func TestNet_CopyData_Reorder(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")

	packets := [][]byte{
		[]byte("packet 0"),
		[]byte("packet 1"),
		[]byte("packet 2"),
		[]byte("packet 3"),
	}

	for _, pkt := range packets {
		connPair.Conn1.WriteToUDPAddrPort(pkt, netip.AddrPort{}, netip.Addr{}, 0)
	}

	// Reorder: 0, 2, 1, 3
	n, err := connPair.senderToRecipient(0, 2, 1, 3)
	assert.NoError(t, err)
	assert.Greater(t, n, 0)

	buffer := make([]byte, 100)

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[0], buffer[:n])

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[2], buffer[:n])

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[1], buffer[:n])

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[3], buffer[:n])
}

func TestNet_CopyData_Duplicate(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")

	packets := [][]byte{
		[]byte("packet 0"),
		[]byte("packet 1"),
		[]byte("packet 2"),
		[]byte("packet 3"),
	}

	for _, pkt := range packets {
		connPair.Conn1.WriteToUDPAddrPort(pkt, netip.AddrPort{}, netip.Addr{}, 0)
	}

	// Duplicate packet 1: 0, 1, 1, 2
	n, err := connPair.senderToRecipient(0, 1, 1, 2)
	assert.NoError(t, err)
	assert.Greater(t, n, 0)

	buffer := make([]byte, 100)

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[0], buffer[:n])

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[1], buffer[:n])

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[1], buffer[:n]) // Duplicate

	n, _, _, _, _ = connPair.Conn2.ReadFromUDPAddrPort(buffer, minDeadline, 0)
	assert.Equal(t, packets[2], buffer[:n])
}

func TestNet_CopyData_EmptyQueue(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")

	n, err := connPair.senderToRecipient()
	assert.NoError(t, err)
	assert.Equal(t, 0, n)
}

func TestNet_CopyData_InvalidIndices(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")

	connPair.Conn1.WriteToUDPAddrPort([]byte("packet"), netip.AddrPort{}, netip.Addr{}, 0)

	// Invalid indices are skipped
	n, err := connPair.senderToRecipient(-1, 100)
	assert.NoError(t, err)
	assert.Equal(t, 0, n)
}

func TestNet_CopyData_ClosedConnection(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	connPair.Conn1.WriteToUDPAddrPort([]byte("packet"), netip.AddrPort{}, netip.Addr{}, 0)

	connPair.Conn1.Close()

	_, err := connPair.senderToRecipient()
	assert.Error(t, err)
}

func TestNet_CopyData_ClosedPartner(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")
	connPair.Conn1.WriteToUDPAddrPort([]byte("packet"), netip.AddrPort{}, netip.Addr{}, 0)

	connPair.Conn2.Close()

	_, err := connPair.senderToRecipient()
	assert.Error(t, err)
}

// =============================================================================
// QUEUE COUNT TESTS
// =============================================================================

func TestNet_QueueCounts(t *testing.T) {
	connPair := NewConnPair("sender", "receiver")

	assert.Equal(t, 0, connPair.nrOutgoingPacketsSender())
	assert.Equal(t, 0, connPair.nrOutgoingPacketsReceiver())
	assert.Equal(t, 0, connPair.nrIncomingPacketsSender())
	assert.Equal(t, 0, connPair.nrIncomingPacketsRecipient())

	connPair.Conn1.WriteToUDPAddrPort([]byte("packet 1"), netip.AddrPort{}, netip.Addr{}, 0)
	connPair.Conn1.WriteToUDPAddrPort([]byte("packet 2"), netip.AddrPort{}, netip.Addr{}, 0)

	assert.Equal(t, 2, connPair.nrOutgoingPacketsSender())

	connPair.senderToRecipient()

	assert.Equal(t, 0, connPair.nrOutgoingPacketsSender())
	assert.Equal(t, 2, connPair.nrIncomingPacketsRecipient())
}

// Elapsed must run from the caller's stamp, not from a stopwatch started
// inside the call: whatever sits in between is real waiting, and dropping it
// dates the arrival too early and shortens every RTT sample computed from it.
func TestUDPNetworkConn_ElapsedIncludesTimeBeforeTheCall(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer udp.Close()
	nc := newUDPNetworkConn(udp)

	const gap = 20 * time.Millisecond
	const timeout = 50 * time.Millisecond

	nowNano := Now()
	time.Sleep(gap) // stands in for the work between the stamp and the call

	buf := make([]byte, 100)
	// Nothing is sent, so this returns when the deadline at nowNano+timeout fires.
	_, _, _, elapsed, _ := nc.ReadFromUDPAddrPort(buf, uint64(timeout), nowNano)

	assert.GreaterOrEqual(t, elapsed, uint64(40*time.Millisecond),
		"elapsed must be measured from the caller's stamp, not from inside the call")
}

func TestSinceNano_ClampsBackwardsClock(t *testing.T) {
	future := Now() + uint64(time.Hour)
	assert.Equal(t, uint64(0), sinceNano(future))
	assert.Greater(t, sinceNano(Now()-uint64(time.Millisecond)), uint64(0))
}

// =============================================================================
// MULTI-HOMED HOST TESTS (real UDP)
// =============================================================================
// A wildcard-bound listener on a host with several addresses must reply from
// the address the peer used. Replying from the kernel's default source instead
// gets the packet dropped by any stateful firewall or NAT in front of the peer.
func TestMultiHomed_ReplyUsesContactedAddress(t *testing.T) {
	// Two loopback addresses stand in for a multi-homed host.
	const a1, a2 = "127.0.0.1", "127.0.0.2"

	srv, err := Listen(WithListenAddr("0.0.0.0:0")) // wildcard: the broken case
	assert.NoError(t, err)
	defer srv.Close()
	srvPort := srv.localConn.(*udpNetworkConn).conn.LocalAddr().(*net.UDPAddr).Port

	// The responder's localAddr is owned by its event loop, so it is read
	// here, on that goroutine, and published over a channel.
	contacted := make(chan netip.Addr, 8)
	go srv.Loop(context.Background(), func(ctx context.Context, s *Stream) error {
		if s != nil {
			if d, _ := s.Read(); len(d) > 0 {
				s.Write([]byte("pong"))
				contacted <- s.conn.localAddr
			}
		}
		return nil
	})

	for _, dst := range []string{a1, a2} {
		t.Run("contacted via "+dst, func(t *testing.T) {
			// Bind the client to a fixed local address so we can see exactly
			// what the reply's source was.
			raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.3")})
			assert.NoError(t, err)
			defer raw.Close()

			cli, err := Listen(withNetworkConn(newUDPNetworkConn(raw)))
			assert.NoError(t, err)
			defer cli.Close()

			conn, err := cli.Dial(fmt.Sprintf("%s:%d", dst, srvPort))
			assert.NoError(t, err)
			st := conn.Stream(0)

			var got int
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			sent := false
			cli.Loop(ctx, func(ctx context.Context, s *Stream) error {
				if !sent {
					if n, _ := st.Write([]byte("ping")); n > 0 {
						sent = true
					}
				}
				if d, _ := st.Read(); len(d) > 0 {
					got += len(d)
					return fmt.Errorf("done")
				}
				return nil
			})
			assert.Positive(t, got, "no reply reached the client")

			// The responder is the wildcard-bound side, so it is the one that
			// has to remember which of its addresses was contacted.
			select {
			case srvLocal := <-contacted:
				assert.Equal(t, netip.MustParseAddr(dst), srvLocal,
					"responder must reply from the address the peer contacted")
			case <-time.After(2 * time.Second):
				t.Fatal("responder never reported a local address")
			}
		})
	}
}

// =============================================================================
// CLOCK
// =============================================================================

// Setting the system's clock must not move what is due: stamps and deadlines
// come from the monotonic clock, which a time.Time without "m=" has lost
func TestNow_Monotonic(t *testing.T) {
	before := time.Now()
	now := Now()
	assert.InDelta(t, before.UnixNano(), int64(now), float64(time.Second), "it starts at the wall clock's time")
	assert.Contains(t, clockStart.String(), "m=")
	assert.Contains(t, timeOf(now+secondNano).String(), "m=")
	assert.InDelta(t, int64(time.Second), int64(timeOf(now+secondNano).Sub(before)), float64(100*time.Millisecond))
	assert.GreaterOrEqual(t, Now(), now)
}

// =============================================================================
// WAKE-UP
// =============================================================================

// A wake-up that comes after the loop has decided how long to wait, and before
// it does wait, must not be lost: the read would set its own deadline over it
func TestNet_WakeBeforeRead(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	assert.NoError(t, err)
	defer udp.Close()
	c := newUDPNetworkConn(udp)
	buf := make([]byte, 100)

	assert.NoError(t, c.TimeoutReadNow())
	_, _, _, elapsed, err := c.ReadFromUDPAddrPort(buf, 2*secondNano, Now())
	assert.True(t, isTimeout(err))
	assert.Less(t, elapsed, uint64(secondNano), "the read ends at once")

	_, _, _, elapsed, err = c.ReadFromUDPAddrPort(buf, 20*msNano, Now())
	assert.True(t, isTimeout(err))
	assert.GreaterOrEqual(t, elapsed, uint64(20*msNano), "one wake-up ends one read")
}
