package httpapi

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"uuid"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/store"
)

func addRouteRPCRoutes(handlers *handlerSet, services Services) {
	api := rpcAPI{services: services}
	addRPCRoute(handlers, endpointRouteActivation, api.routeActivation)
	addRPCRoute(handlers, endpointRouteApply, api.applyRoute)
	addRPCRoute(handlers, endpointRouteConfigGet, api.routeConfig)
	addRPCRoute(handlers, endpointRouteConfigPut, api.saveRouteConfig)
	addRPCRoute(handlers, endpointRouteGeoIPCountries, api.geoIPCountries)
	addRPCRoute(handlers, endpointRouteListsGet, api.routeLists)
	addRPCRoute(handlers, endpointRouteListConfigGet, api.routeListConfig)
	addRPCRoute(handlers, endpointRouteListConfigPut, api.saveRouteListConfig)
	addRPCRoute(handlers, endpointRouteListRefresh, api.refreshRouteLists)
	addRPCRoute(handlers, endpointRouteListActivation, api.routeListActivation)
	addRPCRoute(handlers, endpointRouteListsPost, api.createRouteList)
	addRPCRoute(handlers, endpointRouteListGet, api.routeList)
	addRPCRoute(handlers, endpointRouteListPut, api.saveRouteList)
	addRPCRoute(handlers, endpointRouteListDelete, api.deleteRouteList)
	addRPCRoute(handlers, endpointRouteRulesGet, api.routeRules)
	addRPCRoute(handlers, endpointRouteRulesPost, api.createRouteRule)
	addRPCRoute(handlers, endpointRouteRulesPriority, api.changeRouteRulePriority)
	addRPCRoute(handlers, endpointRouteRuleGet, api.routeRule)
	addRPCRoute(handlers, endpointRouteRulePut, api.saveRouteRule)
	addRPCRoute(handlers, endpointRouteRuleDelete, api.deleteRouteRule)
	addRPCRoute(handlers, endpointRouteRulesTest, api.testRouteRule)
	addRPCRoute(handlers, endpointRouteRulesBlockHistory, api.routeBlockHistory)
}

func (a rpcAPI) routeActivation(ctx context.Context, _ *emptyRequest) (*contractroute.ActivationStatus, error) {
	if a.services.Lists == nil && a.services.Rules == nil {
		return nil, unavailable("route runtime is unavailable")
	}
	result := contractroute.ActivationStatus{}
	if a.services.Lists != nil {
		status, err := a.services.Lists.ActivationStatus(ctx)
		if err != nil {
			return nil, err
		}
		result.HostIndexRefreshAt = status.HostIndexRefreshAt
	}
	if a.services.Rules != nil {
		status, err := a.services.Rules.ActivationStatus(ctx)
		if err != nil {
			return nil, err
		}
		result.SavedRevision = status.SavedRevision
		result.RunningConfig = status.RunningConfig
		result.Applying = status.Applying
		result.AppliedRevision = status.AppliedRevision
		result.RuleApplyAt = status.ApplyAt
		result.Error = status.Error
		result.ListIssues = status.ListIssues
		result.SkippedRules = status.SkippedRules
		result.DegradedRules = status.DegradedRules
	}
	return &result, nil
}
func (a rpcAPI) applyRoute(ctx context.Context, _ *emptyRequest) (*emptyResponse, error) {
	if a.services.Lists == nil && a.services.Rules == nil {
		return nil, unavailable("route runtime is unavailable")
	}
	if a.services.Rules != nil {
		if err := a.services.Rules.Apply(ctx); err != nil {
			return nil, err
		}
	} else if a.services.Lists != nil {
		if err := a.services.Lists.Apply(ctx); err != nil {
			return nil, err
		}
	}
	return &emptyResponse{}, nil
}
func (a rpcAPI) routeConfig(ctx context.Context, _ *emptyRequest) (*contractroute.Config, error) {
	if a.services.RouteSettings == nil {
		return nil, unavailable("route settings store is unavailable")
	}
	value, err := a.services.RouteSettings.Settings(ctx)
	if err != nil {
		return nil, err
	}
	result := routeConfigFromStore(value)
	return &result, nil
}
func (a rpcAPI) saveRouteConfig(ctx context.Context, request *contractroute.Config) (*contractroute.Config, error) {
	if a.services.RouteSettings == nil {
		return nil, unavailable("route settings store is unavailable")
	}
	stored, err := a.services.RouteSettings.SaveConfig(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	a.scheduleRouteApply()
	result := routeConfigFromStore(stored)
	return &result, nil
}
func (a rpcAPI) routeLists(ctx context.Context, request *listRequest) (*contractroute.RouteList, error) {
	if a.services.RouteLists == nil {
		return nil, unavailable("route list store is unavailable")
	}
	items, err := a.services.RouteLists.ListRouteLists(ctx)
	if err != nil {
		return nil, err
	}
	if query := strings.TrimSpace(request.Query); query != "" {
		items = filterRouteListItems(items, query)
	}
	page := max(request.Page, 1)
	size := max(request.PageSize, 0)
	return &contractroute.RouteList{Items: paginate(items, page, size), Page: contractroute.Page{Page: page, PageSize: size, Total: len(items)}}, nil
}
func (a rpcAPI) routeListConfig(ctx context.Context, _ *emptyRequest) (*contractroute.ListConfig, error) {
	if a.services.RouteSettings == nil {
		return nil, unavailable("route settings store is unavailable")
	}
	value, err := a.services.RouteSettings.ListSettings(ctx)
	if err != nil {
		return nil, err
	}
	result := routeListConfigFromStore(value)
	return &result, nil
}
func (a rpcAPI) saveRouteListConfig(ctx context.Context, request *contractroute.ListConfig) (*contractroute.ListConfig, error) {
	if a.services.RouteSettings == nil {
		return nil, unavailable("route list settings store is unavailable")
	}
	interval, err := strconv.ParseUint(request.RefreshInterval, 10, 64)
	if err != nil {
		return nil, badRequest(err)
	}
	stored, err := a.services.RouteSettings.SaveListConfig(ctx, *request, interval)
	if err != nil {
		return nil, badRequest(err)
	}
	if err := a.scheduleListApply(ctx); err != nil {
		return nil, err
	}
	result := routeListConfigFromStore(stored)
	return &result, nil
}
func (a rpcAPI) refreshRouteLists(ctx context.Context, _ *emptyRequest) (*emptyResponse, error) {
	if a.services.Lists == nil {
		return nil, unavailable("list controller is unavailable")
	}
	if err := a.services.Lists.Refresh(ctx); err != nil {
		return nil, err
	}
	return &emptyResponse{}, nil
}
func (a rpcAPI) routeListActivation(ctx context.Context, _ *emptyRequest) (*contractroute.ListActivationStatus, error) {
	if a.services.Lists == nil {
		return nil, unavailable("list controller is unavailable")
	}
	return pointer(a.services.Lists.ActivationStatus(ctx))
}
func (a rpcAPI) createRouteList(ctx context.Context, request *contractroute.RouteListDetail) (*contractroute.RouteListDetail, error) {
	if a.services.RouteLists == nil {
		return nil, unavailable("route list store is unavailable")
	}
	if request.ID == "" {
		request.ID = uuid.New().String()
	}
	if err := a.services.RouteLists.SaveRouteList(ctx, *request, 0); err != nil {
		return nil, badRequest(err)
	}
	if err := a.scheduleListApply(ctx); err != nil {
		return nil, err
	}
	return pointer(a.services.RouteLists.GetRouteList(ctx, request.ID))
}
func (a rpcAPI) routeList(ctx context.Context, request *idRequest) (*contractroute.RouteListDetail, error) {
	if a.services.RouteLists == nil {
		return nil, unavailable("route list store is unavailable")
	}
	value, err := a.services.RouteLists.GetRouteList(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, err
	}
	return &value, nil
}

type routeListSaveRequest struct {
	ID string `json:"id"`
	contractroute.RouteListDetail
}

func (a rpcAPI) saveRouteList(ctx context.Context, request *routeListSaveRequest) (*contractroute.RouteListDetail, error) {
	if a.services.RouteLists == nil {
		return nil, unavailable("route list store is unavailable")
	}
	request.RouteListDetail.ID = request.ID
	if err := a.services.RouteLists.SaveRouteList(ctx, request.RouteListDetail, 0); err != nil {
		return nil, badRequest(err)
	}
	if err := a.scheduleListApply(ctx); err != nil {
		return nil, err
	}
	return pointer(a.services.RouteLists.GetRouteList(ctx, request.ID))
}
func (a rpcAPI) deleteRouteList(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.RouteLists == nil {
		return nil, unavailable("route list store is unavailable")
	}
	if err := a.services.RouteLists.DeleteRouteList(ctx, request.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, err
	}
	if err := a.scheduleListApply(ctx); err != nil {
		return nil, err
	}
	return &emptyResponse{}, nil
}
func (a rpcAPI) routeRules(ctx context.Context, request *listRequest) (*contractroute.RuleList, error) {
	if a.services.RouteRules == nil {
		return nil, unavailable("route rule store is unavailable")
	}
	entries, err := a.services.RouteRules.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	if query := strings.TrimSpace(request.Query); query != "" {
		entries = filterRouteRuleEntries(entries, query)
	}
	page := max(request.Page, 1)
	size := max(request.PageSize, 0)
	response := routeRuleListFromEntries(paginate(entries, page, size))
	response.Page = contractroute.Page{Page: page, PageSize: size, Total: len(entries)}
	return &response, nil
}
func (a rpcAPI) createRouteRule(ctx context.Context, request *contractroute.RuleDraft) (*contractroute.RuleDraft, error) {
	if a.services.RouteEditor == nil {
		return nil, unavailable("route editor is unavailable")
	}
	if request.Rule.Revision != 0 {
		return nil, badRequest(errors.New("new rule must have revision zero"))
	}
	result, err := a.services.RouteEditor.Save(ctx, *request)
	if err != nil {
		return nil, badRequest(err)
	}
	a.scheduleRouteApply()
	return &result, nil
}
func (a rpcAPI) changeRouteRulePriority(ctx context.Context, request *changeRulePriorityRequest) (*emptyResponse, error) {
	if a.services.RouteRules == nil {
		return nil, unavailable("route rule store is unavailable")
	}
	if err := validateRulePriorityOperate(request.Operate); err != nil {
		return nil, badRequest(err)
	}
	if err := a.services.RouteRules.ChangePriority(ctx, request.Source.ID, request.Target.ID, request.Operate); err != nil {
		return nil, badRequest(err)
	}
	a.scheduleRouteApply()
	return &emptyResponse{}, nil
}

func (a rpcAPI) routeRule(ctx context.Context, request *idRequest) (*contractroute.RuleDraft, error) {
	if a.services.RouteEditor == nil {
		return nil, unavailable("route editor is unavailable")
	}
	draft, err := a.services.RouteEditor.Get(ctx, request.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, notFound(err)
	}
	if err != nil {
		return nil, err
	}
	return &draft, nil
}

type routeRuleSaveRequest struct {
	ID string `json:"id"`
	contractroute.RuleDraft
}

func (a rpcAPI) saveRouteRule(ctx context.Context, request *routeRuleSaveRequest) (*contractroute.RuleDraft, error) {
	if a.services.RouteEditor == nil {
		return nil, unavailable("route editor is unavailable")
	}
	request.Rule.ID = request.ID
	result, err := a.services.RouteEditor.Save(ctx, request.RuleDraft)
	if err != nil {
		return nil, badRequest(err)
	}
	a.scheduleRouteApply()
	return &result, nil
}
func (a rpcAPI) deleteRouteRule(ctx context.Context, request *idRequest) (*emptyResponse, error) {
	if a.services.RouteRules == nil {
		return nil, unavailable("route rule store is unavailable")
	}
	if err := a.services.RouteRules.DeleteRule(ctx, request.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, notFound(err)
		}
		return nil, err
	}
	a.scheduleRouteApply()
	return &emptyResponse{}, nil
}
func (a rpcAPI) testRouteRule(ctx context.Context, request *contractroute.RuleTestRequest) (*contractroute.RuleTestResponse, error) {
	if a.services.Rules == nil {
		return nil, unavailable("rule controller is unavailable")
	}
	value, err := a.services.Rules.Test(ctx, request.Host)
	if err != nil {
		return nil, badRequest(err)
	}
	return &value, nil
}
func (a rpcAPI) routeBlockHistory(ctx context.Context, _ *emptyRequest) (*contractroute.BlockHistoryList, error) {
	if a.services.Rules == nil {
		return nil, unavailable("rule controller is unavailable")
	}
	return pointer(a.services.Rules.BlockHistory(ctx))
}
func (a rpcAPI) scheduleRouteApply() {
	if a.services.Rules != nil {
		a.services.Rules.ScheduleApply()
	}
}

func (a rpcAPI) scheduleListApply(ctx context.Context) error {
	if a.services.Rules != nil {
		a.services.Rules.ScheduleApply()
		return nil
	}
	if a.services.Lists != nil {
		return a.services.Lists.ApplyChanges(ctx)
	}
	return nil
}

func (a rpcAPI) geoIPCountries(ctx context.Context, _ *emptyRequest) (*contractroute.GeoIPCountries, error) {
	if a.services.Lists == nil {
		return nil, unavailable("list controller is unavailable")
	}
	return pointer(a.services.Lists.GeoIPCountries(ctx))
}
