//go:build !linux

package ops

import "context"

type stubPTYFactory struct{}

func defaultPTYFactory() PTYFactory {
	return stubPTYFactory{}
}

func (stubPTYFactory) Start(context.Context, string, uint16, uint16) (PTYSession, error) {
	return nil, ErrUnsupportedOS
}
