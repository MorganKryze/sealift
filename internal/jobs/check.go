package jobs

import (
	"errors"
	"fmt"
	"slices"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/store"
)

// ReasonNeed is one reason an export request asks: its kind, the
// dependencies a reason for it names, and the fact it answers for.
// Version is the version that asks; From the version a major jump leaves;
// CVEs the ids no version fixes; Peer and PeerVersion the peer and the
// project's version of it a peer conflict excludes; Group the scope and
// account a signal need's packages share. Covered is true when
// a given reason answers it.
type ReasonNeed struct {
	Kind         ReasonKind
	Dependencies []string
	Version      string
	From         string
	CVEs         []string
	Peer         string
	PeerVersion  string
	Group        string // a signal group's "<scope> <account>"
	Covered      bool
}

// ReviewCheck is what the export's own rules say of a request: each
// reason it asks, each refusal it meets, each problem with a given reason,
// and the review the seal would sign.
type ReviewCheck struct {
	Needs          []ReasonNeed
	Refusals       []string
	ReasonProblems []string
	Review         archive.Review

	// problems is the export's refusal, worded in its order.
	problems []string
}

// Ready is true when the export would take the request as it stands.
func (c ReviewCheck) Ready() bool {
	return len(c.problems) == 0
}

// need records n once, and words it as a problem when no reason covers it.
func (c *ReviewCheck) need(n ReasonNeed, words string) {
	if !slices.ContainsFunc(c.Needs, func(o ReasonNeed) bool { return fmt.Sprint(o) == fmt.Sprint(n) }) {
		c.Needs = append(c.Needs, n)
	}
	if !n.Covered {
		c.problems = append(c.problems, words)
	}
}

// CheckExport answers what QueueExport would say of req, through the same
// checks, and the review the seal would sign. It writes nothing and
// queues nothing. An error is QueueExport's refusal before the reasons,
// or a failure to read the analysis.
func (s *Service) CheckExport(projectID, analysisID string, req ExportRequest) (ReviewCheck, error) {
	unlock := s.lockProject(projectID)
	defer unlock()
	project, err := s.store.Project(projectID)
	if err != nil {
		return ReviewCheck{}, err
	}
	if project.Ecosystem == store.Pip {
		result, _, err := s.preparePipExport(project, analysisID, req)
		if unresolved, ok := errors.AsType[*pipSetNotResolved](err); ok {
			return unresolved.check(), nil
		}
		if err != nil {
			return ReviewCheck{}, err
		}
		check := pipCheckOf(result, req.Reasons)
		check.Review = PipReviewOf(result, req.Reasons)
		return check, nil
	}
	result, req, err := s.prepareExport(project, analysisID, req)
	if err != nil {
		return ReviewCheck{}, err
	}
	check := checkOf(result, req, s.Review)
	check.Review = ReviewOf(result, req, nil)
	return check, nil
}
