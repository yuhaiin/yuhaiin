package httpapi

import (
	"context"
	"errors"

	contractdnshistory "github.com/Asutorufa/yuhaiin/pkg/contract/dnshistory"
	"github.com/Asutorufa/yuhaiin/pkg/statistics"
)

// DNSHistoryController serves the DNS query history. Records reveal visited
// domains and client processes, so reads require dns-history:read.
type DNSHistoryController interface {
	List(context.Context, contractdnshistory.ListRequest) (contractdnshistory.ListResponse, error)
	Get(context.Context, int64) (contractdnshistory.Record, error)
	Stats(context.Context, contractdnshistory.StatsRequest) (contractdnshistory.Stats, error)
	Clear(context.Context) (contractdnshistory.ClearResponse, error)
	Settings() contractdnshistory.Settings
	SaveSettings(context.Context, contractdnshistory.Settings) (contractdnshistory.Settings, error)
}

func registerDNSHistoryRoutes(handlers *handlerSet, api rpcAPI) {
	addRPCRoute(handlers, endpointDNSHistoryList, api.dnsHistoryList)
	addRPCRoute(handlers, endpointDNSHistoryGet, api.dnsHistoryGet)
	addRPCRoute(handlers, endpointDNSHistoryStats, api.dnsHistoryStats)
	addRPCRoute(handlers, endpointDNSHistoryClear, api.dnsHistoryClear)
	addRPCRoute(handlers, endpointDNSHistorySettingsGet, api.dnsHistorySettings)
	addRPCRoute(handlers, endpointDNSHistorySettingsPut, api.saveDNSHistorySettings)
}

func (a rpcAPI) dnsHistory() (DNSHistoryController, error) {
	if a.services.DNSHistory == nil {
		return nil, unavailable("dns history is unavailable")
	}
	return a.services.DNSHistory, nil
}

func dnsHistoryError(err error) error {
	switch {
	case errors.Is(err, statistics.ErrDNSHistoryBadRequest):
		return badRequest(err)
	case errors.Is(err, statistics.ErrDNSHistoryNotFound):
		return notFound(err)
	}
	return err
}

func (a rpcAPI) dnsHistoryList(ctx context.Context, request *contractdnshistory.ListRequest) (*contractdnshistory.ListResponse, error) {
	h, err := a.dnsHistory()
	if err != nil {
		return nil, err
	}
	out, err := h.List(ctx, *request)
	return pointer(out, dnsHistoryError(err))
}

func (a rpcAPI) dnsHistoryGet(ctx context.Context, request *contractdnshistory.GetRequest) (*contractdnshistory.Record, error) {
	h, err := a.dnsHistory()
	if err != nil {
		return nil, err
	}
	if request.ID <= 0 {
		return nil, badRequest(errors.New("id is required"))
	}
	out, err := h.Get(ctx, request.ID)
	return pointer(out, dnsHistoryError(err))
}

func (a rpcAPI) dnsHistoryStats(ctx context.Context, request *contractdnshistory.StatsRequest) (*contractdnshistory.Stats, error) {
	h, err := a.dnsHistory()
	if err != nil {
		return nil, err
	}
	out, err := h.Stats(ctx, *request)
	return pointer(out, dnsHistoryError(err))
}

func (a rpcAPI) dnsHistoryClear(ctx context.Context, _ *emptyRequest) (*contractdnshistory.ClearResponse, error) {
	h, err := a.dnsHistory()
	if err != nil {
		return nil, err
	}
	return pointer(h.Clear(ctx))
}

func (a rpcAPI) dnsHistorySettings(context.Context, *emptyRequest) (*contractdnshistory.Settings, error) {
	h, err := a.dnsHistory()
	if err != nil {
		return nil, err
	}
	return pointer(h.Settings(), nil)
}

func (a rpcAPI) saveDNSHistorySettings(ctx context.Context, request *contractdnshistory.Settings) (*contractdnshistory.Settings, error) {
	h, err := a.dnsHistory()
	if err != nil {
		return nil, err
	}
	if err := statistics.ValidateDNSHistorySettings(*request); err != nil {
		return nil, badRequest(err)
	}
	return pointer(h.SaveSettings(ctx, *request))
}
