package httpapi

import (
	"context"
	"github.com/Asutorufa/yuhaiin/pkg/security/secret"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
)

type GatewayController interface {
	Config() contract.Config
	Save(context.Context, contract.Config) (contract.Config, error)
	Test(contract.TestRequest) (contract.TestResult, error)
	Status() contract.RuntimeStatus
	Statistics() contract.StatisticsReport
	ResetStatistics(context.Context, string) error
	CAStatus() contract.CAStatus
	GenerateCA(context.Context, uint64) (contract.CAStatus, error)
	ImportCA(context.Context, contract.CAImport) (contract.CAStatus, error)
	RefreshFilter(context.Context, string) (contract.Config, error)
}

type gatewayCARevisionRequest struct {
	Revision uint64 `json:"revision"`
}

func addGatewayRPCRoutes(handlers *handlerSet, services Services) {
	addRPCRoute(handlers, endpointGatewayFilterRefresh, func(ctx context.Context, r *idRequest) (*contract.Workspace, error) {
		if services.Gateway == nil {
			return nil, unavailable("gateway is unavailable")
		}
		v, err := services.Gateway.RefreshFilter(ctx, r.ID)
		if err != nil {
			return nil, badRequest(err)
		}
		workspace, err := contract.WorkspaceFromConfig(v)
		if err != nil {
			return nil, badRequest(err)
		}
		return &workspace, nil
	})
	service := func() (GatewayController, error) {
		if services.Gateway == nil {
			return nil, unavailable("gateway is unavailable")
		}
		return services.Gateway, nil
	}
	addRPCRoute(handlers, endpointGatewayWorkspaceGet, func(_ context.Context, _ *emptyRequest) (*contract.Workspace, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		workspace, err := contract.WorkspaceFromConfig(s.Config())
		if err != nil {
			return nil, badRequest(err)
		}
		return &workspace, nil
	})
	addRPCRoute(handlers, endpointGatewayWorkspacePut, func(ctx context.Context, r *contract.Workspace) (*contract.Workspace, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		previous, err := contract.WorkspaceFromConfig(s.Config())
		if err != nil {
			return nil, badRequest(err)
		}
		merged, err := secret.Merge(ctx, *r, previous)
		if err != nil {
			return nil, err
		}
		config, err := contract.ConfigFromWorkspace(merged)
		if err != nil {
			return nil, badRequest(err)
		}
		saved, err := s.Save(secret.WithResolvedConfiguration(ctx), config)
		if err != nil {
			return nil, badRequest(err)
		}
		workspace, err := contract.WorkspaceFromConfig(saved)
		if err != nil {
			return nil, badRequest(err)
		}
		return &workspace, nil
	})
	addRPCRoute(handlers, endpointGatewayStatus, func(_ context.Context, _ *emptyRequest) (*contract.RuntimeStatus, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		return new(s.Status()), nil
	})
	addRPCRoute(handlers, endpointGatewayStatistics, func(_ context.Context, _ *emptyRequest) (*contract.StatisticsReport, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		return new(s.Statistics()), nil
	})
	addRPCRoute(handlers, endpointGatewayStatisticsReset, func(ctx context.Context, r *idRequest) (*emptyResponse, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		if err := s.ResetStatistics(ctx, r.ID); err != nil {
			return nil, badRequest(err)
		}
		return new(emptyResponse), nil
	})
	addRPCRoute(handlers, endpointGatewayTest, func(_ context.Context, r *contract.TestRequest) (*contract.TestResult, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		v, err := s.Test(*r)
		if err != nil {
			return nil, badRequest(err)
		}
		return &v, nil
	})
	addRPCRoute(handlers, endpointGatewayCAStatus, func(_ context.Context, _ *emptyRequest) (*contract.CAStatus, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		return new(s.CAStatus()), nil
	})
	addRPCRoute(handlers, endpointGatewayCAGenerate, func(ctx context.Context, r *gatewayCARevisionRequest) (*contract.CAStatus, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		v, err := s.GenerateCA(ctx, r.Revision)
		if err != nil {
			return nil, badRequest(err)
		}
		return &v, nil
	})
	addRPCRoute(handlers, endpointGatewayCAImport, func(ctx context.Context, r *contract.CAImport) (*contract.CAStatus, error) {
		s, err := service()
		if err != nil {
			return nil, err
		}
		v, err := s.ImportCA(ctx, *r)
		if err != nil {
			return nil, badRequest(err)
		}
		return &v, nil
	})
}
