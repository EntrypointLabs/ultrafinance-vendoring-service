package eventsample

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/credential"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/upstream"
)

// notSent lists the catalogue's event types nothing sends yet, so they have no sample.
var notSent = []string{credential.EventAll, credential.EventCopyTraderListed}

// TestEveryEventTypeHasASampleSource checks each catalogue event is built here, built by the wallet, or sent by nothing yet, and each local sample is a JSON object.
func TestEveryEventTypeHasASampleSource(t *testing.T) {
	built := localSamples(uuid.New())
	for _, eventType := range credential.EventTypes() {
		_, isLocal := built[eventType]
		known := isLocal || slices.Contains(walletSent, eventType) || slices.Contains(notSent, eventType)
		require.True(t, known, "%s has no sample; add it to its package's SampleEvents", eventType)
	}
	for eventType, data := range built {
		require.True(t, slices.Contains(credential.EventTypes(), eventType), eventType)
		body, err := json.Marshal(data)
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, json.Unmarshal(body, &fields), eventType)
		require.NotEmpty(t, fields, eventType)
	}
}

// TestSampleComesFromHereOrTheWallet checks a local event is built for the app, a wallet event is read from the wallet, and the wallet's events are testable only when it is configured.
func TestSampleComesFromHereOrTheWallet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/internal/v1/apps/7/webhook-samples", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"events":{"deposit.credited":{"amount":"250000000"}}}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	app := model.App{AppID: 7, PublicID: uuid.New()}
	src := New(upstream.New("wallet", srv.URL, srv.Client()))

	paused, err := src.Sample(ctx, app, credential.EventAppSigningPaused)
	require.NoError(t, err)
	require.Contains(t, string(paused), app.PublicID.String())
	credited, err := src.Sample(ctx, app, credential.EventDepositCredited)
	require.NoError(t, err)
	require.JSONEq(t, `{"amount":"250000000"}`, string(credited))
	_, err = src.Sample(ctx, app, credential.EventPayoutFailed)
	require.Error(t, err)

	require.Contains(t, src.Testable(), credential.EventDepositCredited)
	require.Contains(t, src.Testable(), credential.EventCustomerCreated)
	require.NotContains(t, src.Testable(), credential.EventCopyTraderListed)
	offline := New(upstream.New("wallet", "", http.DefaultClient)).Testable()
	require.NotContains(t, offline, credential.EventDepositCredited)
	require.Contains(t, offline, credential.EventCustomerCreated)
}
