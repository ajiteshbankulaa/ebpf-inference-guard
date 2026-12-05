package workflow

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
)

func TestEscrowWorkflowSuccess(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	act := &Activities{}
	env.RegisterWorkflow(EscrowWorkflow)
	env.RegisterActivity(act)

	env.OnActivity(act.DiscoverProvider, mock.Anything, "p1").Return("http://provider:8081", nil)
	env.OnActivity(act.HoldEscrow, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(act.InvokeProvider, mock.Anything, "http://provider:8081", mock.Anything).Return("ok-tokens", nil)
	env.OnActivity(act.ReleaseEscrow, mock.Anything, "job-1").Return(nil)

	env.ExecuteWorkflow(EscrowWorkflow, EscrowInput{JobID: "job-1", BuyerID: "b1", ProviderID: "p1", Model: "llama3", Prompt: "hi", MaxTokens: 16, AmountCents: 100})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: %v", env.GetWorkflowError())
	}
	var res EscrowResult
	_ = env.GetWorkflowResult(&res)
	if res.Status != "RELEASED" || res.ProviderOutput != "ok-tokens" {
		t.Fatalf("unexpected result: %+v", res)
	}
	env.AssertNotCalled(t, "SlashEscrow", mock.Anything, mock.Anything)
}

func TestEscrowWorkflowDisputeSlash(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	act := &Activities{}
	env.RegisterWorkflow(EscrowWorkflow)
	env.RegisterActivity(act)

	env.OnActivity(act.DiscoverProvider, mock.Anything, "p1").Return("http://provider:8081", nil)
	env.OnActivity(act.HoldEscrow, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity(act.InvokeProvider, mock.Anything, "http://provider:8081", mock.Anything).Return("", errors.New("provider timeout"))
	env.OnActivity(act.SlashEscrow, mock.Anything, "job-2").Return(nil)

	env.ExecuteWorkflow(EscrowWorkflow, EscrowInput{JobID: "job-2", BuyerID: "b1", ProviderID: "p1", Model: "llama3", Prompt: "FAIL", MaxTokens: 16, AmountCents: 100})
	if !env.IsWorkflowCompleted() || env.GetWorkflowError() != nil {
		t.Fatalf("workflow failed: %v", env.GetWorkflowError())
	}
	var res EscrowResult
	_ = env.GetWorkflowResult(&res)
	if res.Status != "SLASHED" {
		t.Fatalf("expected SLASHED, got %+v", res)
	}
	env.AssertNotCalled(t, "ReleaseEscrow", mock.Anything, mock.Anything)
}
