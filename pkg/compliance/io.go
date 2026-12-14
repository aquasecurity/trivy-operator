package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/aquasecurity/trivy-operator/pkg/apis/aquasecurity/v1alpha1"
	"github.com/aquasecurity/trivy-operator/pkg/ext"
	"github.com/aquasecurity/trivy-operator/pkg/kube"
	"github.com/aquasecurity/trivy-operator/pkg/operator/etc"
	"github.com/aquasecurity/trivy-operator/pkg/trivyoperator"
	"github.com/aquasecurity/trivy-operator/pkg/utils"
	"github.com/aquasecurity/trivy/pkg/compliance/report"
	ttypes "github.com/aquasecurity/trivy/pkg/types"
)

type Mgr interface {
	GenerateComplianceReport(ctx context.Context, spec v1alpha1.ReportSpec) error
}

// NewMgr returns a compliance report manager. With alternate report storage
// enabled in config, it reads the misconfiguration reports from, and writes the
// compliance report to, the report directory instead of CRs.
func NewMgr(c client.Client, config etc.Config) Mgr {
	return &cm{
		Logger: ctrl.Log.WithName("compliance"),
		client: c,
		Config: config,
	}
}

type cm struct {
	logr.Logger
	etc.Config
	client client.Client
}

// GenerateComplianceReport generate and public compliance report by spec
func (w *cm) GenerateComplianceReport(ctx context.Context, spec v1alpha1.ReportSpec) error {
	altStorage := w.Config.AltReportStorageEnabled && w.Config.AltReportDir != ""

	var trivyResults []ttypes.Results
	var err error
	if altStorage {
		// misconfiguration reports are files in this mode; there are no CRs to list
		trivyResults, err = misconfigFilesToTrivyResults(w.Config.AltReportDir, w.Logger)
	} else {
		trivyResults, err = misconfigReportToTrivyResults(ctx, w.client)
	}
	if err != nil {
		return err
	}

	status, err := w.buildComplianceReport(spec, trivyResults)
	if err != nil {
		return err
	}
	// generate cluster compliance report
	updatedReport, err := w.createComplianceReport(ctx, spec, status)
	if err != nil {
		return err
	}

	if altStorage {
		// Write the full compliance report to a file
		complianceReportDir := filepath.Join(w.Config.AltReportDir, "cluster_compliance_report")
		if err := os.MkdirAll(complianceReportDir, 0o750); err != nil {
			return fmt.Errorf("could not create compliance report directory: %w", err)
		}
		reportData, err := json.Marshal(updatedReport)
		if err != nil {
			return fmt.Errorf("failed to marshal compliance report: %w", err)
		}
		// typed objects read through the client have an empty Kind
		reportPath := filepath.Join(complianceReportDir, fmt.Sprintf("ClusterComplianceReport-%s.json", updatedReport.Name))
		err = utils.WriteAltReportFile(reportPath, func(f io.Writer) error {
			_, err := f.Write(reportData)
			return err
		})
		if err != nil {
			return fmt.Errorf("failed to write compliance report: %w", err)
		}

		// The detailed results, which can be large, stay in the file only. The CR
		// status keeps the summary and the summary report (one entry per control,
		// used by the compliance metrics) and the update time, from which the
		// reconciler schedules the next run.
		updatedReport.Status.DetailReport = nil
	}
	// update compliance report status
	return w.client.Status().Update(ctx, updatedReport)
}

// createComplianceReport create compliance report
func (w *cm) createComplianceReport(ctx context.Context, reportSpec v1alpha1.ReportSpec, reportStatus v1alpha1.ReportStatus) (*v1alpha1.ClusterComplianceReport, error) {
	reportStatus.UpdateTimestamp = metav1.NewTime(ext.NewSystemClock().Now())
	r := v1alpha1.ClusterComplianceReport{
		ObjectMeta: metav1.ObjectMeta{
			Name: strings.ToLower(reportSpec.Compliance.ID),
			Labels: map[string]string{
				trivyoperator.LabelK8SAppManagedBy: trivyoperator.AppTrivyOperator,
			},
		},
		Status: reportStatus,
	}
	var existing v1alpha1.ClusterComplianceReport
	err := w.client.Get(ctx, types.NamespacedName{
		Name: strings.ToLower(reportSpec.Compliance.ID),
	}, &existing)
	if err != nil {
		return nil, fmt.Errorf("compliance crd with name %s is missing", reportSpec.Compliance.ID)
	}
	copied := existing.DeepCopy()
	copied.Labels = r.Labels
	copied.Status = r.Status
	copied.Spec = reportSpec
	copied.Status.UpdateTimestamp = metav1.NewTime(ext.NewSystemClock().Now())
	return copied, nil
}

// BuildComplianceReport build compliance based on report type {summary | detail}
func (w *cm) buildComplianceReport(spec v1alpha1.ReportSpec, complianceResults []ttypes.Results) (v1alpha1.ReportStatus, error) {
	trivyCompSpec := v1alpha1.ToComplianceSpec(spec.Compliance)
	cr, err := report.BuildComplianceReport(complianceResults, trivyCompSpec)
	if err != nil {
		return v1alpha1.ReportStatus{}, err
	}
	summary := v1alpha1.TotalsCheckCount(cr)
	switch spec.ReportFormat {
	case v1alpha1.ReportSummary:
		rs := report.BuildSummary(cr)
		return v1alpha1.ReportStatus{SummaryReport: v1alpha1.FromSummaryReport(rs), Summary: summary}, nil
	case v1alpha1.ReportDetail:
		return v1alpha1.ReportStatus{DetailReport: v1alpha1.FromDetailReport(cr), Summary: summary}, nil
	default:
		return v1alpha1.ReportStatus{}, errors.New("report type is invalid")
	}
}

// MisconfigReportToTrivyResults convert misconfig and infra assessment report Data to trivy results
func misconfigReportToTrivyResults(ctx context.Context, cli client.Client) ([]ttypes.Results, error) {
	resultsArray := make([]ttypes.Results, 0)
	// collect configaudit report data
	caObjList := &v1alpha1.ConfigAuditReportList{}
	err := cli.List(ctx, caObjList)
	if err != nil {
		return nil, err
	}
	for _, ca := range caObjList.Items {
		results := reportsToResults(ca.Report.Checks, ca.Name, ca.Namespace)
		resultsArray = append(resultsArray, results)
	}
	// collect rbac assessment report data
	raObjList := &v1alpha1.RbacAssessmentReportList{}
	err = cli.List(ctx, raObjList)
	if err != nil {
		return nil, err
	}
	for _, ra := range raObjList.Items {
		results := reportsToResults(ra.Report.Checks, ra.Name, ra.Namespace)
		resultsArray = append(resultsArray, results)
	}
	// collect cluster rbac assessment report data
	craObjList := &v1alpha1.ClusterRbacAssessmentReportList{}
	err = cli.List(ctx, craObjList)
	if err != nil {
		return nil, err
	}
	for _, cra := range craObjList.Items {
		results := reportsToResults(cra.Report.Checks, cra.Name, cra.Namespace)
		resultsArray = append(resultsArray, results)
	}
	// collect infra assessment report data
	iaObjList := &v1alpha1.InfraAssessmentReportList{}
	err = cli.List(ctx, iaObjList)
	if err != nil {
		return nil, err
	}
	for _, ia := range iaObjList.Items {
		results := reportsToResults(ia.Report.Checks, ia.Name, ia.Namespace)
		resultsArray = append(resultsArray, results)
	}
	// collect cluster infra assessment report data
	ciaObjList := &v1alpha1.ClusterInfraAssessmentReportList{}
	err = cli.List(ctx, ciaObjList)
	if err != nil {
		return nil, err
	}
	for _, cia := range ciaObjList.Items {
		results := reportsToResults(cia.Report.Checks, cia.Name, cia.Namespace)
		resultsArray = append(resultsArray, results)
	}
	return resultsArray, nil
}

func reportsToResults(checks []v1alpha1.Check, name, namespace string) ttypes.Results {
	results := ttypes.Results{}
	for _, check := range checks {
		status := ttypes.MisconfStatusFailure
		if check.Success {
			status = ttypes.MisconfStatusPassed
		}
		id := check.ID
		if !strings.HasPrefix(check.ID, "AVD-") {
			if strings.HasPrefix(check.ID, "KSV") {
				id = fmt.Sprintf("%s-%s-%s", "AVD", "KSV", strings.ReplaceAll(check.ID, "KSV", "0"))
			}
			if strings.HasPrefix(check.ID, "KCV") {
				id = fmt.Sprintf("%s-%s-%s", "AVD", "KCV", strings.ReplaceAll(check.ID, "KCV", ""))
			}
		}
		misconfigResult := ttypes.Result{Target: fmt.Sprintf("%s/%s", namespace, name),
			Misconfigurations: []ttypes.DetectedMisconfiguration{{
				ID:          id,
				AVDID:       id,
				Title:       check.Title,
				Description: check.Description,
				Message:     check.Description,
				Resolution:  check.Remediation,
				Severity:    string(check.Severity),
				Status:      status,
			},
			},
		}
		results = append(results, misconfigResult)
	}
	return results
}

// Directories of alternate report storage that hold misconfiguration findings,
// and whether files of cluster-scoped resources directly in the directory are
// included. Files contain only the report data ({"checks": [...]}), so the
// resource is identified by the path: "<dir>/[<namespace>/]<Kind>-<name>.json".
// This mirrors the CR lists of misconfigReportToTrivyResults, which does not
// include ClusterConfigAuditReports.
var altMisconfigReportDirs = []struct {
	dir                  string
	includeClusterScoped bool
}{
	{dir: "config_audit_reports"},
	{dir: "rbac_assessment_reports", includeClusterScoped: true},
	{dir: "infra_assessment_reports", includeClusterScoped: true},
	{dir: "cluster_infra_assessment_reports", includeClusterScoped: true},
}

// misconfigFilesToTrivyResults is the alternate storage counterpart of
// misconfigReportToTrivyResults. A file that cannot be read or parsed is
// skipped and logged, so that one bad file does not stop the report.
func misconfigFilesToTrivyResults(altReportDir string, log logr.Logger) ([]ttypes.Results, error) {
	resultsArray := make([]ttypes.Results, 0)
	add := func(path, namespace, fileName string, clusterScopedOnly bool) {
		results, err := misconfigFileToResults(path, namespace, fileName, clusterScopedOnly)
		if err != nil {
			log.Error(err, "Skipping unreadable report file", "path", path)
			return
		}
		if results != nil {
			resultsArray = append(resultsArray, results)
		}
	}
	for _, d := range altMisconfigReportDirs {
		dir := filepath.Join(altReportDir, d.dir)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				// namespaced resources: <dir>/<namespace>/<Kind>-<name>.json
				nsDir := filepath.Join(dir, entry.Name())
				nsEntries, err := os.ReadDir(nsDir)
				if err != nil {
					return nil, err
				}
				for _, nsEntry := range nsEntries {
					if nsEntry.Type().IsRegular() {
						add(filepath.Join(nsDir, nsEntry.Name()), entry.Name(), nsEntry.Name(), false)
					}
				}
				continue
			}
			// cluster-scoped resources: <dir>/<Kind>-<name>.json. Files of
			// namespaced kinds here are left over from the flat layout of
			// earlier versions and are ignored.
			if d.includeClusterScoped && entry.Type().IsRegular() {
				add(filepath.Join(dir, entry.Name()), "", entry.Name(), true)
			}
		}
	}
	return resultsArray, nil
}

func misconfigFileToResults(path, namespace, fileName string, clusterScopedOnly bool) (ttypes.Results, error) {
	if !strings.HasSuffix(fileName, ".json") || strings.HasPrefix(fileName, ".") {
		return nil, nil
	}
	// kinds never contain "-", names may
	kind, name, ok := strings.Cut(strings.TrimSuffix(fileName, ".json"), "-")
	if !ok {
		return nil, nil
	}
	if clusterScopedOnly && !kube.IsClusterScopedKind(kind) {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var report struct {
		Checks []v1alpha1.Check `json:"checks"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	// same target name as the CR the report would otherwise be stored in
	return reportsToResults(report.Checks, strings.ToLower(kind)+"-"+name, namespace), nil
}
