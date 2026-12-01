package store

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/relay/messages"
)

const storeWaitTimeout = 2 * time.Second

type MocPeer struct {
	id            messages.PeerID
	authenticated bool
	closed        bool
}

type blockingPeer struct {
	id      messages.PeerID
	entered chan struct{}
	release chan struct{}
}

func (m *MocPeer) Close() {
	m.closed = true
}

func (m *MocPeer) Authenticated() bool {
	return m.authenticated
}

func (m *MocPeer) ID() messages.PeerID {
	return m.id
}

func (p *blockingPeer) Close() {
	close(p.entered)
	<-p.release
}

func (p *blockingPeer) Authenticated() bool {
	return false
}

func (p *blockingPeer) ID() messages.PeerID {
	return p.id
}

func TestStore_DeletePeer(t *testing.T) {
	s := NewStore()

	pID := messages.HashID("peer_one")
	p := &MocPeer{id: pID}
	_, _ = s.AddPeer(p)
	s.DeletePeer(p)
	if _, ok := s.Peer(pID); ok {
		t.Errorf("peer was not deleted")
	}
}

func TestStore_DeleteDeprecatedPeer(t *testing.T) {
	s := NewStore()

	pID1 := messages.HashID("peer_one")
	pID2 := messages.HashID("peer_one")

	p1 := &MocPeer{id: pID1}
	p2 := &MocPeer{id: pID2}

	_, _ = s.AddPeer(p1)
	_, _ = s.AddPeer(p2)
	s.DeletePeer(p1)

	if _, ok := s.Peer(pID2); !ok {
		t.Errorf("second peer was deleted")
	}
}

func TestStore_StagedPeerIsRoutableButNotPublished(t *testing.T) {
	s := NewStore()
	notifier := NewPeerNotifier()
	listener := notifier.NewListener(func([]messages.PeerID) {}, func([]messages.PeerID) {})
	defer notifier.RemoveListener(listener)

	id := messages.HashID("staged-peer")
	peer := &MocPeer{id: id}
	s.StagePeer(peer)

	_, published := s.Peer(id)
	assert.False(t, published, "a staged peer must not appear online")
	assert.Empty(t, s.Peers(), "a staged peer must not be returned as published")
	assert.Empty(t, s.GetOnlinePeersAndRegisterInterest([]messages.PeerID{id}, listener), "a staged peer must not be reported online")

	routable, ok := s.PeerForRouting(id)
	require.True(t, ok, "a staged peer must still be routable")
	assert.Same(t, peer, routable)

	replaced, ok, err := s.PublishPeer(peer)
	require.NoError(t, err)
	assert.False(t, replaced, "the first publication must not report a replacement")
	require.True(t, ok, "the staged peer must be publishable")

	publishedPeer, ok := s.Peer(id)
	require.True(t, ok, "a published peer must appear online")
	assert.Same(t, peer, publishedPeer)
	assert.Equal(t, []messages.PeerID{id}, s.GetOnlinePeersAndRegisterInterest([]messages.PeerID{id}, listener))
}

func TestStore_DeleteStagedPeer(t *testing.T) {
	s := NewStore()
	id := messages.HashID("staged-peer")
	peer := &MocPeer{id: id}

	s.StagePeer(peer)
	require.True(t, s.DeletePeer(peer))
	_, ok := s.PeerForRouting(id)
	assert.False(t, ok, "deleting a staged peer must remove it from routing")
	assert.False(t, s.DeletePeer(peer), "deleting an absent peer must report false")
}

func TestStore_ShardedAddAndGet(t *testing.T) {
	s := NewStore()

	const n = 1000
	for i := 0; i < n; i++ {
		id := messages.HashID(fmt.Sprintf("shard-test-peer-%d", i))
		replaced, err := s.AddPeer(&MocPeer{id: id})
		require.NoError(t, err)
		if replaced {
			t.Fatalf("peer %d reported as replaced on first add", i)
		}
	}

	peers := s.Peers()
	assert.Len(t, peers, n)

	seen := make(map[messages.PeerID]struct{}, n)
	for _, p := range peers {
		seen[p.ID()] = struct{}{}
	}
	for i := 0; i < n; i++ {
		id := messages.HashID(fmt.Sprintf("shard-test-peer-%d", i))
		got, ok := s.Peer(id)
		require.True(t, ok, "peer %d not found", i)
		assert.Equal(t, id, got.ID())
		assert.Contains(t, seen, id)
	}
}

func TestStore_ShardsDistributePeers(t *testing.T) {
	s := NewStore()

	const n = 1000
	for i := 0; i < n; i++ {
		_, err := s.AddPeer(&MocPeer{id: messages.HashID(fmt.Sprintf("dist-%d", i))})
		require.NoError(t, err)
	}

	nonEmpty := 0
	for i := range s.shards {
		s.shards[i].mu.RLock()
		if len(s.shards[i].peers) > 0 {
			nonEmpty++
		}
		s.shards[i].mu.RUnlock()
	}
	assert.Greater(t, nonEmpty, 1, "peers should spread across shards")
}

func TestStore_ShardedConcurrentAccess(t *testing.T) {
	s := NewStore()

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				id := messages.HashID(fmt.Sprintf("worker-%d-peer-%d", w, i))
				p := &MocPeer{id: id}
				_, _ = s.AddPeer(p)
				if _, ok := s.Peer(id); !ok {
					t.Errorf("peer %s not found right after add", id)
					return
				}
				s.Peers()
				s.DeletePeer(p)
			}
		}(w)
	}
	wg.Wait()
	assert.Empty(t, s.Peers())
}

func TestStore_GetOnlinePeersAndRegisterInterest(t *testing.T) {
	s := NewStore()
	notifier := NewPeerNotifier()
	listener := notifier.NewListener(func([]messages.PeerID) {}, func([]messages.PeerID) {})
	defer notifier.RemoveListener(listener)

	onlineID := messages.HashID("online-peer")
	offlineID := messages.HashID("offline-peer")
	_, err := s.AddPeer(&MocPeer{id: onlineID})
	require.NoError(t, err)

	online := s.GetOnlinePeersAndRegisterInterest([]messages.PeerID{onlineID, offlineID}, listener)
	require.Len(t, online, 1)
	assert.Equal(t, onlineID, online[0])
}

func TestStore_AuthenticatedPeerIsNotTakenOver(t *testing.T) {
	id := messages.HashID("peer_one")

	tests := []struct {
		name                               string
		oldAuthenticated, newAuthenticated bool
		wantReplaced                       bool
	}{
		{"legacy replaces legacy", false, false, true},
		{"authenticated replaces legacy", false, true, true},
		{"authenticated replaces authenticated", true, true, true},
		{"legacy cannot replace authenticated", true, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewStore()
			oldPeer := &MocPeer{id: id, authenticated: tc.oldAuthenticated}
			newPeer := &MocPeer{id: id, authenticated: tc.newAuthenticated}
			_, err := s.AddPeer(oldPeer)
			require.NoError(t, err)

			replaced, err := s.AddPeer(newPeer)
			stored, _ := s.Peer(id)
			if !tc.wantReplaced {
				assert.ErrorIs(t, err, ErrAuthenticatedPeerExists)
				assert.Same(t, oldPeer, stored, "the authenticated peer must stay")
				assert.False(t, oldPeer.closed, "the authenticated peer must not be closed")
				return
			}
			require.NoError(t, err)
			assert.True(t, replaced, "the second peer is a reconnection")
			assert.Same(t, newPeer, stored, "the new peer must replace the old one")
			assert.True(t, oldPeer.closed, "the replaced peer must be closed")
		})
	}
}

func TestStore_AddPeerClosesReplacedPeerOutsideLock(t *testing.T) {
	s := NewStore()

	id := messages.HashID("peer_one")
	old := &blockingPeer{id: id, entered: make(chan struct{}), release: make(chan struct{})}
	releaseOld := sync.OnceFunc(func() { close(old.release) })
	t.Cleanup(releaseOld)
	replacement := &MocPeer{id: id}
	_, err := s.AddPeer(old)
	require.NoError(t, err)

	replaced := make(chan bool, 1)
	go func() {
		ok, _ := s.AddPeer(replacement)
		replaced <- ok
	}()
	select {
	case <-old.entered:
	case <-time.After(storeWaitTimeout):
		require.Fail(t, "the replaced peer must be closed")
	}

	stored := make(chan IPeer, 1)
	go func() {
		p, _ := s.Peer(id)
		bystander := &MocPeer{id: messages.HashID("bystander")}
		_, _ = s.AddPeer(bystander)
		s.DeletePeer(bystander)
		stored <- p
	}()
	select {
	case p := <-stored:
		assert.Same(t, replacement, p, "the replacement must be stored before the old peer is closed")
	case <-time.After(storeWaitTimeout):
		assert.Fail(t, "the store must stay usable while a replaced peer is closing")
	}

	releaseOld()
	select {
	case wasReplaced := <-replaced:
		assert.True(t, wasReplaced, "replacing a peer must be reported")
	case <-time.After(storeWaitTimeout):
		assert.Fail(t, "adding the peer must finish once the replaced peer is closed")
	}
}
