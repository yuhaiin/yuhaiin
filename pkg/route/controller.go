package route

import (
	"context"
	"database/sql"
	"errors"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
)

type ListController struct {
	lists *Lists
}

func NewListController(lists *Lists) ListController {
	return ListController{lists: lists}
}

func (c ListController) Refresh(ctx context.Context) error {
	if c.lists == nil {
		return errors.New("list controller is unavailable")
	}
	return c.lists.Refresh(ctx)
}

func (c ListController) ApplyChanges(context.Context) error {
	if c.lists == nil {
		return errors.New("list controller is unavailable")
	}
	c.lists.ApplyListChanges()
	return nil
}

func (c ListController) Apply(context.Context) error {
	if c.lists == nil {
		return errors.New("list controller is unavailable")
	}
	return c.lists.ApplyListChangesNow()
}

func (c ListController) ActivationStatus(context.Context) (contractroute.ListActivationStatus, error) {
	if c.lists == nil {
		return contractroute.ListActivationStatus{}, errors.New("list controller is unavailable")
	}
	return c.lists.ActivationStatus(), nil
}

func (c ListController) GeoIPCountries(ctx context.Context) (contractroute.GeoIPCountries, error) {
	if err := ctx.Err(); err != nil {
		return contractroute.GeoIPCountries{}, err
	}
	if c.lists == nil {
		return contractroute.GeoIPCountries{}, errors.New("list controller is unavailable")
	}
	return c.lists.GeoIPCountries()
}

type RuleController struct {
	rules *Rules
}

func NewRuleController(rules *Rules) RuleController {
	return RuleController{rules: rules}
}

func (c RuleController) ScheduleApply() {
	if c.rules != nil {
		c.rules.ScheduleApply()
	}
}

func (c RuleController) Apply(ctx context.Context) error {
	if c.rules == nil {
		return errors.New("rule controller is unavailable")
	}
	return c.rules.Apply(ctx)
}

func (c RuleController) ActivationStatus(ctx context.Context) (contractroute.RuleActivationStatus, error) {
	if c.rules == nil {
		return contractroute.RuleActivationStatus{}, errors.New("rule controller is unavailable")
	}
	return c.rules.ActivationStatus(ctx)
}

func (c RuleController) Test(ctx context.Context, host string) (contractroute.RuleTestResponse, error) {
	if c.rules == nil {
		return contractroute.RuleTestResponse{}, errors.New("rule controller is unavailable")
	}
	return c.rules.Test(ctx, host)
}

func (c RuleController) BlockHistory(ctx context.Context) (contractroute.BlockHistoryList, error) {
	if c.rules == nil {
		return contractroute.BlockHistoryList{}, errors.New("rule controller is unavailable")
	}
	return c.rules.BlockHistory(ctx)
}

func (c RuleController) CommitConfiguration(ctx context.Context, tx *sql.Tx, validate bool) error {
	if c.rules == nil {
		return errors.New("rule controller is unavailable")
	}
	return c.rules.CommitConfiguration(ctx, tx, validate)
}

func (c RuleController) WithConfiguration(ctx context.Context, apply func(context.Context) error) error {
	if c.rules == nil {
		return errors.New("rule controller is unavailable")
	}
	return c.rules.WithConfiguration(ctx, apply)
}

func (c RuleController) PrefetchConfiguration(ctx context.Context, urls []string) error {
	if c.rules == nil {
		return errors.New("rule controller is unavailable")
	}
	return c.rules.PrefetchConfiguration(ctx, urls)
}
