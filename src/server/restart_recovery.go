package server

func restartRecoveredWith(shutdown func() error, restart func() error, retryable bool) (bool, bool, error) {
	if shutdown != nil {
		if err := shutdown(); err != nil {
			return false, false, err
		}
	}
	if err := restart(); err != nil {
		return false, retryable, err
	}
	return true, false, nil
}

func restartRecoveredWithSupervisor(shutdown func() error) (bool, bool, error) {
	if err := shutdown(); err != nil {
		return false, false, err
	}
	return false, false, ErrDatabaseRecoveryRestart
}
