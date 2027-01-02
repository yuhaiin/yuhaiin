package httpapi

import (
	"context"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/gateway"
)

type GatewayController interface {
	Config() contract.Config
	SaveWorkspace(context.Context, contract.Workspace) (contract.Config, error)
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

func (a rpcAPI) gateway() (GatewayController, error) {
	if a.services.Gateway == nil {
		return nil, unavailable("gateway is unavailable")
	}
	return a.services.Gateway, nil
}

func (a rpcAPI) refreshGatewayFilter(ctx context.Context, r *idRequest) (*contract.Workspace, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	v, err := s.RefreshFilter(ctx, r.ID)
	if err != nil {
		return nil, badRequest(err)
	}
	workspace, err := contract.WorkspaceFromConfig(v)
	if err != nil {
		return nil, badRequest(err)
	}
	return &workspace, nil
}

func (a rpcAPI) gatewayWorkspace(_ context.Context, _ *emptyRequest) (*contract.Workspace, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	workspace, err := contract.WorkspaceFromConfig(s.Config())
	if err != nil {
		return nil, badRequest(err)
	}
	return &workspace, nil
}

func (a rpcAPI) saveGatewayWorkspace(ctx context.Context, r *contract.Workspace) (*contract.Workspace, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	saved, err := s.SaveWorkspace(ctx, *r)
	if err != nil {
		return nil, badRequest(err)
	}
	workspace, err := contract.WorkspaceFromConfig(saved)
	if err != nil {
		return nil, badRequest(err)
	}
	return &workspace, nil
}

func (a rpcAPI) gatewayStatus(_ context.Context, _ *emptyRequest) (*contract.RuntimeStatus, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	return new(s.Status()), nil
}

func (a rpcAPI) gatewayStatistics(_ context.Context, _ *emptyRequest) (*contract.StatisticsReport, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	return new(s.Statistics()), nil
}

func (a rpcAPI) resetGatewayStatistics(ctx context.Context, r *idRequest) (*emptyResponse, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	if err := s.ResetStatistics(ctx, r.ID); err != nil {
		return nil, badRequest(err)
	}
	return new(emptyResponse), nil
}

func (a rpcAPI) testGateway(_ context.Context, r *contract.TestRequest) (*contract.TestResult, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	v, err := s.Test(*r)
	if err != nil {
		return nil, badRequest(err)
	}
	return &v, nil
}

func (a rpcAPI) gatewayCA(_ context.Context, _ *emptyRequest) (*contract.CAStatus, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	return new(s.CAStatus()), nil
}

func (a rpcAPI) generateGatewayCA(ctx context.Context, r *gatewayCARevisionRequest) (*contract.CAStatus, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	v, err := s.GenerateCA(ctx, r.Revision)
	if err != nil {
		return nil, badRequest(err)
	}
	return &v, nil
}

func (a rpcAPI) importGatewayCA(ctx context.Context, r *contract.CAImport) (*contract.CAStatus, error) {
	s, err := a.gateway()
	if err != nil {
		return nil, err
	}
	v, err := s.ImportCA(ctx, *r)
	if err != nil {
		return nil, badRequest(err)
	}
	return &v, nil
}
