package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
)

// listenerGeneration keeps the bound sockets separate from the HTTP server
// instances so a timeout reload can replace servers without rebinding ports.
type listenerGeneration struct {
	id        uint64
	servers   []*http.Server
	listeners []*generationListener
}

type generationListener struct {
	addr net.Addr
	conn chan net.Conn
	done chan struct{}
	once sync.Once
}

func newGenerationListener(addr net.Addr) *generationListener {
	return &generationListener{addr: addr, conn: make(chan net.Conn), done: make(chan struct{})}
}

func (l *generationListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conn:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *generationListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *generationListener) Addr() net.Addr { return l.addr }

type listenerReloadState struct {
	mu          sync.RWMutex
	active      *listenerGeneration
	generations map[uint64]*listenerGeneration
	listeners   []net.Listener
	events      chan generationExit
	done        chan struct{}
	closed      bool
}

type generationExit struct {
	id  uint64
	err error
}

func (s *Server) startListenerGeneration(httpListener, httpsListener net.Listener, timeouts httpTimeoutSettings) *listenerGeneration {
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	startForwarders := false
	if s.listenerState == nil {
		state := &listenerReloadState{events: make(chan generationExit, 8), done: make(chan struct{}), generations: make(map[uint64]*listenerGeneration)}
		if httpListener != nil {
			state.listeners = append(state.listeners, httpListener)
		}
		if httpsListener != nil {
			state.listeners = append(state.listeners, httpsListener)
		}
		s.listenerState = state
		startForwarders = true
	}
	state := s.listenerState
	if state.closed {
		return nil
	}
	id := s.nextGeneration.Add(1)
	generation := &listenerGeneration{id: id}
	if httpListener != nil {
		virtual := newGenerationListener(httpListener.Addr())
		server := s.newHTTPServer(httpListener.Addr().String(), timeouts)
		generation.listeners = append(generation.listeners, virtual)
		generation.servers = append(generation.servers, server)
		go s.serveGeneration(id, server, virtual, false, state.events, state.done)
	}
	if httpsListener != nil {
		virtual := newGenerationListener(httpsListener.Addr())
		server := s.newHTTPServer(httpsListener.Addr().String(), timeouts)
		server.TLSConfig = s.httpsTLSConfig()
		generation.listeners = append(generation.listeners, virtual)
		generation.servers = append(generation.servers, server)
		go s.serveGeneration(id, server, virtual, true, state.events, state.done)
	}
	state.mu.Lock()
	old := state.active
	state.active = generation
	state.generations[id] = generation
	state.mu.Unlock()
	if startForwarders {
		for index, listener := range state.listeners {
			go s.forwardListener(state, index, listener)
		}
	}
	if old != nil {
		go s.drainListenerGeneration(old)
	}
	if len(generation.servers) > 0 {
		if httpListener != nil && s.HTTP == nil {
			s.HTTP = generation.servers[0]
		}
		if httpsListener != nil && s.HTTPS == nil {
			index := 0
			if httpListener != nil {
				index = 1
			}
			s.HTTPS = generation.servers[index]
		}
	}
	return generation
}

func (s *Server) newHTTPServer(addr string, timeouts httpTimeoutSettings) *http.Server {
	return &http.Server{Addr: addr, Handler: http.HandlerFunc(s.serveCurrentRouter), ReadTimeout: timeouts.read, WriteTimeout: timeouts.write, IdleTimeout: timeouts.idle}
}

func (s *Server) forwardListener(state *listenerReloadState, index int, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		state.mu.RLock()
		generation := state.active
		if generation == nil {
			state.mu.RUnlock()
			_ = conn.Close()
			continue
		}
		if index >= len(generation.listeners) {
			state.mu.RUnlock()
			_ = conn.Close()
			continue
		}
		select {
		case generation.listeners[index].conn <- conn:
		case <-generation.listeners[index].done:
			_ = conn.Close()
		}
		state.mu.RUnlock()
	}
}

func (s *Server) serveGeneration(id uint64, server *http.Server, listener net.Listener, tls bool, events chan<- generationExit, done <-chan struct{}) {
	var err error
	if tls {
		err = server.ServeTLS(listener, "", "")
	} else {
		err = server.Serve(listener)
	}
	select {
	case events <- generationExit{id: id, err: err}:
	case <-done:
	}
}

func (s *Server) drainListenerGeneration(generation *listenerGeneration) {
	for _, server := range generation.servers {
		_ = server.Shutdown(context.Background())
	}
	s.listenerMu.Lock()
	state := s.listenerState
	s.listenerMu.Unlock()
	if state != nil {
		state.mu.Lock()
		delete(state.generations, generation.id)
		state.mu.Unlock()
	}
}

func (s *Server) reloadHTTPTimeouts() {
	s.listenerMu.Lock()
	state := s.listenerState
	if state == nil || state.closed {
		s.listenerMu.Unlock()
		return
	}
	listeners := append([]net.Listener(nil), state.listeners...)
	s.listenerMu.Unlock()
	var httpListener, httpsListener net.Listener
	if len(listeners) == 1 {
		if s.HTTPS != nil && s.HTTP == nil {
			httpsListener = listeners[0]
		} else {
			httpListener = listeners[0]
		}
	} else if len(listeners) > 1 {
		httpListener, httpsListener = listeners[0], listeners[1]
	}
	s.startListenerGeneration(httpListener, httpsListener, s.httpTimeouts())
}

func (s *Server) closeListenerState(ctx context.Context) error {
	s.listenerMu.Lock()
	state := s.listenerState
	if state == nil || state.closed {
		s.listenerMu.Unlock()
		return nil
	}
	state.closed = true
	close(state.done)
	state.mu.Lock()
	active := state.active
	state.active = nil
	generations := make([]*listenerGeneration, 0, len(state.generations))
	for _, generation := range state.generations {
		generations = append(generations, generation)
	}
	state.generations = make(map[uint64]*listenerGeneration)
	state.mu.Unlock()
	s.listenerMu.Unlock()
	var errs []error
	if active != nil && len(generations) == 0 {
		generations = append(generations, active)
	}
	for _, generation := range generations {
		for _, server := range generation.servers {
			if err := server.Shutdown(ctx); err != nil {
				_ = server.Close()
				errs = append(errs, err)
			}
		}
	}
	for _, listener := range state.listeners {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
