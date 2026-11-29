package cli

import (
	"github.com/xiaosq2000/sing-box-manager/internal/api"
	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/tun"
)

// selectionAPI chooses the active runtime API (TUN when active, else Mixed).
func selectionAPI(env Env, layout paths.Layout) (*api.Client, error) {
	if !tunActive(env) {
		client, _, err := localAPI(layout)
		return client, err
	}
	return activeTunAPI(layout)
}

// activeTunAPI reads the owner's saved TUN API credentials.
func activeTunAPI(layout paths.Layout) (*api.Client, error) {
	state, err := tun.ReadState(layout)
	if err != nil || state.APIPort < 1 || state.APIPort > 65535 || state.APISecret == "" || state.Interface != tun.InterfaceName {
		return nil, i18n.New("The active TUN has no valid saved API state for this user. Run 'sbc tun off' as its owner.")
	}
	return api.New(state.APIPort, state.APISecret), nil
}
