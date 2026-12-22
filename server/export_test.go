package server

// SetLastSubscriptionID makes s continue its subscription ids after id.
func SetLastSubscriptionID(s *Server, id uint32) {
	s.subs.mu.Lock()
	defer s.subs.mu.Unlock()
	s.subs.nextSub = id
}

// SetCreateSessionHook sets a function CreateSession runs after the client
// checks; nil removes it.
func SetCreateSessionHook(f func()) { testHookCreateSession = f }
