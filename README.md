# Prowler Cloud - IaC Security GitHub Action

<p align="center">
  <img src="images/prowler-logo.svg" alt="Prowler" width="120" />
</p>

<p align="center">
  <strong>Shift-left security scanning for Infrastructure as Code</strong><br/>
  Detect misconfigurations, secrets, vulnerabilities, and license issues in Terraform, CloudFormation, Kubernetes, Dockerfiles, Helm charts, and more in GitHub Actions.
</p>

<p align="center">
  <a href="https://github.com/prowler-cloud/prowler-iac-action/actions/workflows/test-action.yml"><img src="https://img.shields.io/github/actions/workflow/status/prowler-cloud/prowler-iac-action/test-action.yml?label=Tests&logo=github" alt="Tests"></a>
  <a href="https://docs.prowler.com"><img src="https://img.shields.io/badge/docs-prowler.com-blueviolet" alt="Docs"></a>
  <a href="https://github.com/prowler-cloud/prowler"><img src="https://img.shields.io/github/stars/prowler-cloud/prowler?style=social" alt="Stars"></a>
</p>

## What This Action Does

This action runs a **Docker container** with [Prowler](https://github.com/prowler-cloud/prowler) and [Trivy](https://github.com/aquasecurity/trivy) pre-installed to scan your Infrastructure as Code. Everything runs inside the container -- no setup steps needed on the runner.

It can:

- Scan local IaC files or a remote Git repository
- Generate a **SARIF report** and upload it to the GitHub Security tab
- Emit GitHub Actions annotations on pull requests
- Generate HTML, CSV, and JSON-OCSF reports
- Push results to [Prowler Cloud](https://prowler.com)
- Fail the workflow when findings meet a severity threshold

## Supported IaC Frameworks

| Framework | File Types |
|-----------|-----------|
| Terraform | `.tf`, `.tf.json`, `.tfvars` |
| Terraform Plan | JSON plan output |
| CloudFormation | YAML and JSON templates |
| Kubernetes | YAML manifests |
| Helm | Chart directories |
| Dockerfile | `Dockerfile` |
| Azure ARM | JSON templates |
| Ansible | YAML playbooks |

## Quick Start

### Minimal pull request scan

```yaml
name: Prowler IaC Scan

on:
  pull_request:
    paths:
      - '**/*.tf'
      - '**/*.yml'
      - '**/*.yaml'
      - '**/Dockerfile'

permissions:
  contents: read

jobs:
  prowler-iac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Prowler IaC Scan
        uses: prowler-cloud/prowler-iac-action@v1
        with:
          scan_path: "."
          severity: "critical high"
          fail_on_severity: "critical"
```

### Scan with SARIF upload and cloud push

```yaml
name: Prowler IaC Scan

on:
  pull_request:
    paths:
      - 'terraform/**'
      - 'k8s/**'
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  prowler-iac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Prowler IaC Scan
        id: prowler
        uses: prowler-cloud/prowler-iac-action@v1
        with:
          api_key: ${{ secrets.PROWLER_CLOUD_API_KEY }}
          scan_path: "./terraform"
          severity: "critical high medium"
          scanners: "misconfig secret vuln"
          output_formats: "html csv"
          output_directory: "prowler-results"
          push_to_cloud: "true"
          show_annotations: "true"
          fail_on_severity: "high"

      - name: Upload SARIF to GitHub Security
        if: always() && steps.prowler.outputs.sarif_file != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.prowler.outputs.sarif_file }}
          category: prowler-iac

      - name: Upload reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: prowler-iac-report
          path: prowler-results/
```

> **Note:** The SARIF upload step must be a separate step in your workflow because Docker-based actions cannot invoke other actions. The action generates the SARIF file and exposes its path via the `sarif_file` output.

## Inputs

| Input | Description | Required | Default |
|-------|-------------|----------|---------|
| `api_key` | Prowler Cloud API key for pushing results | No | -- |
| `scan_path` | Local path to scan | No | `.` |
| `scan_repository_url` | Remote repository URL to scan | No | -- |
| `severity` | Severity filter: `critical high medium low` | No | -- |
| `scanners` | Enabled scanners: `misconfig secret vuln license` | No | `misconfig secret` |
| `output_formats` | Additional output formats: `html csv json-ocsf` | No | `json-ocsf` |
| `output_directory` | Output directory for generated reports | No | `prowler-output` |
| `push_to_cloud` | Push results to Prowler Cloud | No | `false` |
| `provider_uid` | Prowler Cloud provider identifier | No | Repository URL |
| `exclude_path` | Comma-separated paths to exclude | No | -- |
| `show_annotations` | Emit GitHub Actions annotations on pull requests | No | `true` |
| `fail_on_severity` | Fail when findings meet or exceed a severity | No | -- |
| `generate_sarif` | Generate a SARIF report for GitHub Security tab | No | `true` |
| `extra_args` | Additional plain `prowler iac` arguments without shell quoting | No | -- |
| `github_token` | GitHub token for scanning private repositories | No | -- |

## Outputs

| Output | Description |
|--------|-------------|
| `exit_code` | Prowler scan exit code. `0` means no blocking findings, `3` means findings were detected. |
| `results_directory` | Directory containing generated reports |
| `sarif_file` | Path to the SARIF report file (empty if `generate_sarif` is `false`) |
| `critical_count` | Number of critical findings |
| `high_count` | Number of high findings |
| `medium_count` | Number of medium findings |
| `low_count` | Number of low findings |
| `total_findings` | Total number of findings |

## SARIF and GitHub Security Tab

When `generate_sarif` is `true` (the default), the action runs Trivy separately to produce a SARIF file. Prowler does not generate SARIF natively, so this step invokes `trivy fs --format sarif` with the same scanners and severity filters.

To upload the SARIF file to the GitHub Security tab, add a step after the scan:

```yaml
- name: Upload SARIF to GitHub Security
  if: always() && steps.prowler.outputs.sarif_file != ''
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.prowler.outputs.sarif_file }}
    category: prowler-iac
```

This requires `permissions: security-events: write` in your workflow.

## Behavior Notes

- `json-ocsf` is always included in the executed scan command.
- `fail_on_severity` is evaluated from parsed JSON results, not from the raw scanner exit code.
- Exit code `3` is treated as a completed scan with findings. Other non-zero operational failures stop the action.
- `show_annotations` creates GitHub Actions annotations in the workflow and PR checks experience. It does not currently create file-and-line review comments.
- `extra_args` is intentionally restricted to plain space-separated arguments. Shell syntax, quoting, command substitution, and redirection are not supported.
- The Docker image bundles specific versions of Prowler and Trivy. To use different versions, build from the Dockerfile with custom build args.

## Prowler Cloud Integration

[Prowler Cloud](https://prowler.com) provides a centralized dashboard for IaC findings.

1. Create an API key in Prowler Cloud.
2. Save it as a GitHub Actions secret, for example `PROWLER_CLOUD_API_KEY`.
3. Set `push_to_cloud: "true"` and pass `api_key: ${{ secrets.PROWLER_CLOUD_API_KEY }}`.

If `provider_uid` is not set, the action uses `https://github.com/<owner>/<repo>`.

## Advanced Examples

### Scan a remote repository

```yaml
- uses: prowler-cloud/prowler-iac-action@v1
  with:
    scan_repository_url: "https://github.com/org/infra-repo"
    github_token: ${{ secrets.GITHUB_TOKEN }}
```

### Exclude fixtures from scanning

```yaml
- uses: prowler-cloud/prowler-iac-action@v1
  with:
    scan_path: "."
    exclude_path: "test/fixtures,examples/demo"
```

### Disable SARIF generation

```yaml
- uses: prowler-cloud/prowler-iac-action@v1
  with:
    scan_path: "."
    generate_sarif: "false"
```

## Troubleshooting

| Issue | Guidance |
|-------|----------|
| No reports were generated | Confirm the target path contains supported IaC files. |
| `push_to_cloud` fails | Ensure `api_key` is set and valid when `push_to_cloud: "true"` is used. |
| SARIF upload fails | Ensure `permissions: security-events: write` is granted and `sarif_file` output is not empty. |
| Annotations are missing | Annotations are only emitted on `pull_request` events when `show_annotations: "true"`. |
| Private repository scan fails | Pass a token through `github_token` when scanning a remote private repository. |
| Docker build is slow on first run | The first run builds the Docker image. Subsequent runs in the same repo use the cached image. |

## License

This action is licensed under the [Apache License 2.0](LICENSE).

## Resources

- [Prowler Documentation](https://docs.prowler.com)
- [Prowler GitHub Repository](https://github.com/prowler-cloud/prowler)
- [Prowler Cloud](https://prowler.com)
- [Getting Started with IaC Provider](https://docs.prowler.com/user-guide/providers/iac/getting-started-iac)
