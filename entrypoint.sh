#!/usr/bin/env bash
set -euo pipefail

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

trim() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "$value"
}

require_boolean() {
  local name="$1"
  local value="$2"
  case "$value" in
    true|false) ;;
    *)
      echo "::error::'$name' must be 'true' or 'false'."
      exit 1
      ;;
  esac
}

validate_words() {
  local label="$1"
  local raw="$2"
  shift 2
  local allowed=("$@")
  local token ok

  for token in $raw; do
    ok=0
    for candidate in "${allowed[@]}"; do
      if [ "$token" = "$candidate" ]; then
        ok=1
        break
      fi
    done
    if [ "$ok" -ne 1 ]; then
      echo "::error::Unsupported $label value '$token'."
      exit 1
    fi
  done
}

# ---------------------------------------------------------------------------
# Read inputs (GitHub passes them as INPUT_<UPPER_NAME>)
# ---------------------------------------------------------------------------

API_KEY="${INPUT_API_KEY:-}"
SCAN_PATH="${INPUT_SCAN_PATH:-.}"
SCAN_REPOSITORY_URL="${INPUT_SCAN_REPOSITORY_URL:-}"
SEVERITY="${INPUT_SEVERITY:-}"
SCANNERS="${INPUT_SCANNERS:-misconfig secret}"
OUTPUT_FORMATS="${INPUT_OUTPUT_FORMATS:-json-ocsf}"
OUTPUT_DIRECTORY="${INPUT_OUTPUT_DIRECTORY:-prowler-output}"
PUSH_TO_CLOUD="${INPUT_PUSH_TO_CLOUD:-false}"
PROVIDER_UID="${INPUT_PROVIDER_UID:-}"
EXCLUDE_PATH="${INPUT_EXCLUDE_PATH:-}"
EXTRA_ARGS="${INPUT_EXTRA_ARGS:-}"
GITHUB_TOKEN_INPUT="${INPUT_GITHUB_TOKEN:-}"
SHOW_ANNOTATIONS="${INPUT_SHOW_ANNOTATIONS:-true}"
FAIL_ON_SEVERITY="${INPUT_FAIL_ON_SEVERITY:-}"
GENERATE_SARIF="${INPUT_GENERATE_SARIF:-true}"

GITHUB_REPOSITORY_NAME="${GITHUB_REPOSITORY:-}"

# ---------------------------------------------------------------------------
# Validate inputs
# ---------------------------------------------------------------------------

require_boolean "push_to_cloud" "$PUSH_TO_CLOUD"
require_boolean "show_annotations" "$SHOW_ANNOTATIONS"
require_boolean "generate_sarif" "$GENERATE_SARIF"

if [ -n "$SCAN_REPOSITORY_URL" ] && [ "$SCAN_PATH" != "." ]; then
  echo "::error::'scan_repository_url' cannot be used together with a custom 'scan_path'."
  exit 1
fi

if [ "$PUSH_TO_CLOUD" = "true" ] && [ -z "$API_KEY" ]; then
  echo "::error::'api_key' is required when 'push_to_cloud' is true."
  exit 1
fi

if [ -n "$SEVERITY" ]; then
  validate_words "severity" "$SEVERITY" critical high medium low
fi

validate_words "scanner" "$SCANNERS" misconfig secret vuln license

if [ -n "$OUTPUT_FORMATS" ]; then
  validate_words "output format" "$OUTPUT_FORMATS" json-ocsf html csv
fi

if [ -n "$EXTRA_ARGS" ]; then
  if [[ "$EXTRA_ARGS" =~ [\`\$\(\)\{\}\;\&\|\<\>\\] ]] || [[ "$EXTRA_ARGS" == *$'\n'* ]] || [[ "$EXTRA_ARGS" == *\"* ]] || [[ "$EXTRA_ARGS" == *\'* ]]; then
    echo "::error::'extra_args' supports only plain space-separated arguments without shell syntax or quoting."
    exit 1
  fi
fi

# ---------------------------------------------------------------------------
# Build prowler iac command
# ---------------------------------------------------------------------------

cmd=(prowler iac)

if [ -n "$SCAN_REPOSITORY_URL" ]; then
  cmd+=(--scan-repository-url "$SCAN_REPOSITORY_URL")
  if [ -n "$GITHUB_TOKEN_INPUT" ]; then
    cmd+=(--personal-access-token "$GITHUB_TOKEN_INPUT")
  fi
  scan_target="repository"
else
  cmd+=(--scan-path "$SCAN_PATH")
  scan_target="path"
fi

if [ -n "$SEVERITY" ]; then
  read -r -a severity_parts <<< "$SEVERITY"
  cmd+=(--severity "${severity_parts[@]}")
fi

read -r -a scanner_parts <<< "$SCANNERS"
cmd+=(--scanners "${scanner_parts[@]}")

# Ensure json-ocsf is always included (needed for parsing)
declare -A seen_formats=()
output_parts=("json-ocsf")
seen_formats["json-ocsf"]=1
for format in $OUTPUT_FORMATS; do
  if [ -z "${seen_formats[$format]:-}" ]; then
    output_parts+=("$format")
    seen_formats["$format"]=1
  fi
done
cmd+=(--output-formats "${output_parts[@]}")
cmd+=(--output-directory "$OUTPUT_DIRECTORY")

if [ "$PUSH_TO_CLOUD" = "true" ]; then
  export PROWLER_CLOUD_API_KEY="$API_KEY"
  cmd+=(--push-to-cloud)
  if [ -n "$PROVIDER_UID" ]; then
    cmd+=(--provider-uid "$PROVIDER_UID")
  else
    cmd+=(--provider-uid "https://github.com/$GITHUB_REPOSITORY_NAME")
  fi
fi

if [ -n "$EXCLUDE_PATH" ]; then
  IFS=',' read -r -a raw_paths <<< "$EXCLUDE_PATH"
  for raw_path in "${raw_paths[@]}"; do
    trimmed_path="$(trim "$raw_path")"
    if [ -n "$trimmed_path" ]; then
      cmd+=(--exclude-path "$trimmed_path")
    fi
  done
fi

if [ -n "$EXTRA_ARGS" ]; then
  read -r -a extra_parts <<< "$EXTRA_ARGS"
  cmd+=("${extra_parts[@]}")
fi

# ---------------------------------------------------------------------------
# Run Prowler IaC scan
# ---------------------------------------------------------------------------

echo "::group::Prowler IaC Scan Configuration"
echo "Target type: $scan_target"
echo "Output directory: $OUTPUT_DIRECTORY"
echo "Output formats: ${output_parts[*]}"
echo "Push to cloud: $PUSH_TO_CLOUD"
echo "Generate SARIF: $GENERATE_SARIF"
echo "::endgroup::"

set +e
"${cmd[@]}"
prowler_exit=$?
set -e

echo "exit_code=$prowler_exit" >> "$GITHUB_OUTPUT"
echo "results_directory=$OUTPUT_DIRECTORY" >> "$GITHUB_OUTPUT"

if [ "$prowler_exit" -ne 0 ] && [ "$prowler_exit" -ne 3 ]; then
  echo "::error::Prowler exited with code $prowler_exit due to an operational failure."
  exit "$prowler_exit"
fi

# ---------------------------------------------------------------------------
# Generate SARIF via Trivy (Prowler does not produce SARIF natively)
# ---------------------------------------------------------------------------

sarif_file=""
if [ "$GENERATE_SARIF" = "true" ]; then
  echo "::group::Generating SARIF Report"

  mkdir -p "$OUTPUT_DIRECTORY"
  sarif_file="${OUTPUT_DIRECTORY}/prowler-iac.sarif"

  trivy_sarif_cmd=(trivy fs --format sarif --output "$sarif_file")

  # Mirror the same scanners used for the Prowler scan
  trivy_sarif_cmd+=(--scanners "$(IFS=,; echo "${scanner_parts[*]}")")

  if [ -n "$SEVERITY" ]; then
    # Trivy expects uppercase comma-separated severities
    upper_severity=$(echo "$SEVERITY" | tr '[:lower:]' '[:upper:]' | tr ' ' ',')
    trivy_sarif_cmd+=(--severity "$upper_severity")
  fi

  if [ -n "$EXCLUDE_PATH" ]; then
    IFS=',' read -r -a raw_paths <<< "$EXCLUDE_PATH"
    skip_dirs=""
    for raw_path in "${raw_paths[@]}"; do
      trimmed_path="$(trim "$raw_path")"
      if [ -n "$trimmed_path" ]; then
        if [ -n "$skip_dirs" ]; then
          skip_dirs="${skip_dirs},${trimmed_path}"
        else
          skip_dirs="$trimmed_path"
        fi
      fi
    done
    if [ -n "$skip_dirs" ]; then
      trivy_sarif_cmd+=(--skip-dirs "$skip_dirs")
    fi
  fi

  # Determine scan target for SARIF
  if [ -n "$SCAN_REPOSITORY_URL" ]; then
    # Prowler already cloned the repo; scan the output directory's parent or workspace
    # For repository scans, use the GitHub workspace
    trivy_sarif_cmd+=("${GITHUB_WORKSPACE:-.}")
  else
    trivy_sarif_cmd+=("$SCAN_PATH")
  fi

  set +e
  "${trivy_sarif_cmd[@]}"
  trivy_exit=$?
  set -e

  if [ "$trivy_exit" -ne 0 ]; then
    echo "::warning::Trivy SARIF generation exited with code $trivy_exit. SARIF report may be incomplete."
  fi

  if [ -f "$sarif_file" ]; then
    echo "SARIF report generated: $sarif_file"
    echo "sarif_file=$sarif_file" >> "$GITHUB_OUTPUT"
  else
    echo "::warning::SARIF file was not generated."
  fi

  echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# Parse JSON results for severity counts
# ---------------------------------------------------------------------------

echo "::group::Parsing Scan Results"

critical=0
high=0
medium=0
low=0

if [ -d "$OUTPUT_DIRECTORY" ]; then
  mapfile -t json_files < <(find "$OUTPUT_DIRECTORY" -type f -name '*.json' | sort)
  if [ "${#json_files[@]}" -gt 0 ]; then
    for json_file in "${json_files[@]}"; do
      critical=$((critical + $(jq '[.[] | select(.severity_id == 4 or .severity == "critical" or .severity == "Critical")] | length' "$json_file" 2>/dev/null || echo 0)))
      high=$((high + $(jq '[.[] | select(.severity_id == 3 or .severity == "high" or .severity == "High")] | length' "$json_file" 2>/dev/null || echo 0)))
      medium=$((medium + $(jq '[.[] | select(.severity_id == 2 or .severity == "medium" or .severity == "Medium")] | length' "$json_file" 2>/dev/null || echo 0)))
      low=$((low + $(jq '[.[] | select(.severity_id == 1 or .severity == "low" or .severity == "Low")] | length' "$json_file" 2>/dev/null || echo 0)))
    done
  else
    echo "::warning::No JSON output files found in '$OUTPUT_DIRECTORY'."
  fi
else
  echo "::warning::Output directory '$OUTPUT_DIRECTORY' was not created."
fi

total=$((critical + high + medium + low))

echo "critical_count=$critical" >> "$GITHUB_OUTPUT"
echo "high_count=$high" >> "$GITHUB_OUTPUT"
echo "medium_count=$medium" >> "$GITHUB_OUTPUT"
echo "low_count=$low" >> "$GITHUB_OUTPUT"
echo "total_findings=$total" >> "$GITHUB_OUTPUT"

echo "Critical: $critical"
echo "High:     $high"
echo "Medium:   $medium"
echo "Low:      $low"
echo "Total:    $total"

echo "::endgroup::"

# ---------------------------------------------------------------------------
# GitHub Step Summary
# ---------------------------------------------------------------------------

{
  echo "### Prowler IaC Security Scan"
  echo ""
  echo "| Severity | Count |"
  echo "|----------|-------|"
  echo "| Critical | $critical |"
  echo "| High | $high |"
  echo "| Medium | $medium |"
  echo "| Low | $low |"
  echo "| **Total** | **$total** |"
  echo ""
  if [ -n "$sarif_file" ] && [ -f "$sarif_file" ]; then
    echo "> SARIF report generated at \`$sarif_file\`"
  fi
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

# ---------------------------------------------------------------------------
# PR annotations
# ---------------------------------------------------------------------------

if [ "$SHOW_ANNOTATIONS" = "true" ] && [ "${GITHUB_EVENT_NAME:-}" = "pull_request" ]; then
  echo "::group::PR Annotations"
  if [ "${#json_files[@]:-0}" -gt 0 ]; then
    for json_file in "${json_files[@]}"; do
      jq -r '.[] | select(.status == "FAIL" or .status_id == 2) | "\(.severity // "unknown")|\(.resource.name // .resource // "unknown")|\(.finding_info.title // .check_id // "unknown")|\(.remediation.description // .remediation.recommendation // "N/A")"' "$json_file" 2>/dev/null | while IFS='|' read -r sev resource title remediation; do
        if [ "$sev" = "critical" ] || [ "$sev" = "Critical" ] || [ "$sev" = "high" ] || [ "$sev" = "High" ]; then
          echo "::error title=[$sev] $title::Resource: $resource. Remediation: $remediation"
        else
          echo "::warning title=[$sev] $title::Resource: $resource. Remediation: $remediation"
        fi
      done
    done
  fi
  echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# Enforce severity threshold
# ---------------------------------------------------------------------------

if [ -n "$FAIL_ON_SEVERITY" ]; then
  fail=0
  case "$FAIL_ON_SEVERITY" in
    critical)
      [ "$critical" -gt 0 ] && fail=1
      ;;
    high)
      [ "$critical" -gt 0 ] || [ "$high" -gt 0 ] && fail=1
      ;;
    medium)
      [ "$critical" -gt 0 ] || [ "$high" -gt 0 ] || [ "$medium" -gt 0 ] && fail=1
      ;;
    low)
      [ "$critical" -gt 0 ] || [ "$high" -gt 0 ] || [ "$medium" -gt 0 ] || [ "$low" -gt 0 ] && fail=1
      ;;
    *)
      echo "::error::Unsupported fail_on_severity value '$FAIL_ON_SEVERITY'."
      exit 1
      ;;
  esac

  if [ "$fail" -eq 1 ]; then
    echo "::error::Prowler scan found findings at or above '$FAIL_ON_SEVERITY' severity. Failing the workflow."
    exit 1
  fi
fi
