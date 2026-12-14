"""Run the local suite and record protected checks and inert baseline comparisons."""
import argparse
import hashlib
import json
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

from record_secure_evidence import ROOT, case_results

CATALOG = ROOT / 'tests' / 'security_topic_catalog.json'
ARGUMENTS = ['-m', 'unittest', 'discover', '-s', 'tests', '-v']
STATUS_PATTERN = re.compile(r'^([\w.]+) \.\.\. (ok|FAIL|ERROR|skipped .+)$')
TOTAL_PATTERN = re.compile(r'(?m)^Ran (\d+) tests? in ([\d.]+)s$')

APP_SOURCES = {'app.py', 'auth_security.py', 'authorization.py', 'authorization_demo.py',
               'blue_security.py', 'passkey_security.py', 'saml_security.py'}
STATIC_TARGETS = APP_SOURCES | {'manage_saml.py', 'scripts/seed_demo.py'}
SQL_FIXTURE = 'tests/scan_fixtures/fstring-sql.py'
SQL_RULE = 'rules/fstring-sql.yml'
STATIC_INPUTS = STATIC_TARGETS | {SQL_RULE, SQL_FIXTURE}
ZAP_INPUTS = APP_SOURCES | {'requirements.txt', 'security.js'}


def verify_scan_sources(directory, expected):
    recorded = {}
    for line in (directory / 'source-sha256.txt').read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        recorded[name] = digest
    if set(recorded) != expected:
        raise ValueError('Scan input inventory differs from the expected scope')
    for name, digest in recorded.items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError('Scan inputs differ from the current application')


def scan_result(tool, root):
    report_name = {'Bandit': 'static/bandit.json', 'Semgrep': 'static/semgrep.json',
                   'ZAP': 'zap/zap.json'}[tool]
    evidence = {'tool': tool, 'artifact': report_name, 'status': 'not recorded'}
    if root is None:
        return {**evidence, 'detail': 'Scan directory was not provided.'}
    path = root / report_name
    try:
        verify_scan_sources(path.parent, ZAP_INPUTS if tool == 'ZAP' else STATIC_INPUTS)
        result = json.loads(path.read_text())
        if tool == 'ZAP':
            exit_code = int((path.parent / 'zap-exit.txt').read_text())
            sites = result['site']
            if not sites or any(site['@name'] != 'http://127.0.0.1:8000' for site in sites):
                raise ValueError('ZAP report target differs from isolated loopback scope')
            alerts = [alert for site in sites for alert in site['alerts']]
            valid = exit_code in (0, 2) and all(int(alert['riskcode']) == 0 for alert in alerts)
            detail = f'Passive baseline exit {exit_code}; {len(alerts)} alert categories.'
        else:
            exits = dict(line.split('=', 1) for line in (path.parent / 'static-status.txt').read_text().splitlines())
            if tool == 'Bandit':
                scanned = set(result['metrics']) - {'_totals'}
                scanned = {name.removeprefix('./') for name in scanned}
                clean_run = exits['Bandit exit'] == '0'
                detail = f'{len(scanned)} Python files; {len(result["results"])} findings.'
            else:
                scanned = set(result['paths']['scanned'])
                clean_run = exits['Semgrep project scan exit'] == exits['Semgrep rule test exit'] == '0'
                detail = f'{len(scanned)} Python files; {len(result["results"])} findings; rule controls exit {exits["Semgrep rule test exit"]}.'
            valid = clean_run and scanned == STATIC_TARGETS and not (result['errors'] or result['results'])
        return {**evidence, 'status': 'pass' if valid else 'fail', 'detail': detail}
    except FileNotFoundError:
        return {**evidence, 'detail': 'A required scanner output was unavailable.'}
    except (KeyError, ValueError, TypeError) as exc:
        return {**evidence, 'status': 'fail', 'detail': str(exc)}


def compare_static_control(tool, root, scan):
    if root is None or scan['status'] != 'pass':
        return None
    artifact = f'static/{tool.lower()}-control.json'
    try:
        raw = json.loads((root / artifact).read_text())
    except FileNotFoundError:
        return None
    if tool == 'Bandit':
        result = raw['results']
        scoped = {item['filename'].removeprefix('./') for item in result} == {SQL_FIXTURE}
        findings = [item['line_number'] for item in result if item['test_id'] == 'B608']
        exits = dict(line.split('=', 1) for line in (root / 'static/static-status.txt').read_text().splitlines())
        passed = scoped and not raw['errors'] and len(findings) == len(result) == 2 and exits['Bandit fixture exit'] == '1'
    else:
        check = raw['results'][SQL_RULE]['checks']['secureshop-python-fstring-sql']
        matches = check['matches'][SQL_FIXTURE]
        findings = matches['reported_lines']
        passed = (not raw['config_with_errors'] and not check['errors'] and check['passed']
                  and len(findings) == 2 and findings == matches['expected_lines'])
    return {
        'case': f'{tool} static control',
        'naive_result': f'{tool} reported {len(findings)} findings on the inert static control.',
        'secure_result': scan['detail'],
        'secure_http_status': None,
        'naive_implementation': SQL_FIXTURE,
        'test_command': './scripts/scan_static.sh <isolated-report-directory>',
        'artifacts': [artifact, scan['artifact'], 'static/source-sha256.txt'],
        'control_passed': passed,
    }


def outcome(status):
    if status == 'ok':
        return 'pass'
    if status in ('FAIL', 'ERROR'):
        return 'fail'
    if status.startswith('skipped'):
        return 'skip'
    return 'not recorded'


def topic_outcome(checks, http_records, require_http_capture):
    statuses = {check['status'] for check in checks}
    if not statuses:
        return 'not recorded'
    if 'fail' in statuses:
        return 'fail'
    if 'not recorded' in statuses:
        return 'not recorded'
    if 'skip' in statuses:
        return 'skip'
    if require_http_capture and not http_records:
        return 'not recorded'
    if any(request['expected_status'] != request['observed_status']
           for event in http_records for request in event['requests']):
        return 'fail'
    return 'pass'


def format_table(rows):
    return '\n'.join('| ' + ' | '.join(str(cell).replace('|', r'\|') for cell in row) + ' |' for row in rows)


def write_artifacts(output, report, sanitized_cases, observations, scan_dir):
    output.mkdir(parents=True, exist_ok=True)
    (output / 'results.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    command_details = f"Command: {report['test_command']}\nProcess exit: {report['test_process_exit']}\n"
    log = ['SecureShop protected-suite observations', command_details, *sanitized_cases, '', *observations,
           '', 'Recorded comparisons']
    for entry in report['topics']:
        comparison = entry['comparison']
        if comparison:
            log.extend([f"{entry['request_number']}. {entry['topic']} [{entry['paired_status'].upper()}]",
                        f"Baseline: {comparison['naive_result']}", f"Protected: {comparison['secure_result']}"])
            if comparison.get('model_scope'):
                log.append(f"Model scope: {comparison['model_scope']}")
    (output / 'secure-tests.txt').write_text('\n'.join(log) + '\n', encoding='utf-8')

    overview = [
        ['ID', 'Security topic', 'Feature / endpoint', 'Historical naive reference', 'Current secure result', 'Current paired result'],
        ['---'] * 6,
    ]
    controls = [
        ['ID', 'Cause', 'Implemented defense', 'Code reference', 'Assertion exercised'],
        ['---'] * 5,
    ]
    paired = [
        ['Topic', 'Naive result', 'Secure result', 'Paired status', 'Evidence', 'Code reference'],
        ['---'] * 6,
    ]
    gaps = [
        ['ID and topic', 'Feature / endpoint', 'Naive evidence on record', 'Existing and current secure verification',
         'Missing baseline property', 'Requirement remaining', 'Status'],
        ['---'] * 7,
    ]
    observed = [
        ['Topic IDs', 'Method and endpoint', 'Fixture input', 'Expected HTTP', 'Observed HTTP',
         'Redirect handling', 'Verified state'],
        ['---'] * 7,
    ]
    for entry in report['topics']:
        label = f"{entry['request_number']}. {entry['topic']}"
        historical = ', '.join(entry['historical_cases']) or 'No historical paired record in the supplied evidence'
        refs = '<br>'.join(f"`{case['case']}` · {case['method']} ({case['status']})" for case in entry['checks'])
        if entry.get('scanner_check'):
            scan = entry['scanner_check']
            refs = ' · '.join(filter(None, (refs, f"{scan['tool']} ({scan['status']}): {scan['artifact']}")))
        overview.append([entry['request_number'], entry['topic'], entry['endpoint'], historical, entry['secure_status'],
                         entry['paired_status']])
        comparison = entry['comparison']
        naive_result = entry['naive_status']
        secure_result = entry['secure_status']
        if comparison:
            secure_result = comparison['secure_result']
            if comparison.get('model_scope'):
                naive_result += f" **Scope:** {comparison['model_scope']}"
            if comparison['secure_http_status'] is not None:
                secure_result += f" HTTP {comparison['secure_http_status']}."
            for item in comparison['artifacts']:
                if item.startswith('static/'):
                    source, target = scan_dir / item, output / item
                    if source.resolve() != target.resolve():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(source, target)
            links = ' · '.join(f"[{Path(item).name}]({item})" for item in comparison['artifacts'])
            refs = f"`{comparison['case']}` · {links}<br>{refs}"
        paired.append([label, naive_result, secure_result, entry['paired_status'].upper(),
                       refs, entry['implementation']])
        controls.append([entry['request_number'], entry['root_cause'], entry['defense'], entry['implementation'],
                         entry['asserted_result']])
        if entry['paired_status'] != 'pass':
            gaps.append([label, entry['endpoint'], historical, refs,
                         entry['root_cause'], entry.get('blocking_reason', 'Current-version paired course evidence'),
                         f"Secure: {entry['secure_status']}. Paired: {entry['paired_status']}."])
    requested = {entry['id']: entry['request_number'] for entry in report['topics']}
    for event in report['http_observations']:
        for request in event['requests']:
            observed.append([', '.join(str(requested[topic]) for topic in event['topics']),
                             request['method'] + ' ' + request['endpoint'], request['fixture_input'],
                             request['expected_status'], request['observed_status'],
                             'Follow enabled' if request['follow_redirects'] else 'Original response',
                             ' '.join(event['state_checks'])])

    counts = report['suite']
    total_pass = sum(row['secure_status'] == 'pass' for row in report['topics'])
    gate = report['paired_gate']
    gate_note = (f"Paired acceptance gate: {gate['status'].upper()}. Pair outcomes: "
                 f"{gate['passed']} passed, {gate['failed']} failed, {gate['skipped']} skipped/not verified.")
    intro = [f"Protected unittest cases: {counts['passed']} passed, {counts['failed']} failed, "
             f"{counts['skipped']} skipped. Reported suite total: {counts['reported_total']}.",
             f"Secure-side checks passed for {total_pass} of {len(report['topics'])} requested topics.",
             gate_note,
             f"Recorded inert baseline comparisons: {gate['recorded_comparisons']}. "
             "Historical identifiers are provenance only."]
    (output / 'summary.md').write_text('\n\n'.join([
        '# Secure-side security evidence', *intro, '[Machine-readable results](results.json) · [Sanitized suite log](secure-tests.txt)',
        format_table(overview), '## Captured HTTP results', format_table(observed),
        '## Defenses exercised by mapped assertions', format_table(controls),
    ]) + '\n', encoding='utf-8')
    (output / 'gaps.md').write_text('\n\n'.join([
        '# Per-topic evidence gaps',
        'The rows below still need passing paired evidence. Named historical records come from the earlier upstream revision.',
        format_table(gaps),
    ]) + '\n', encoding='utf-8')
    (output / 'paired.md').write_text('\n\n'.join([
        '# Paired evidence acceptance', gate_note,
        'Passing pairs use offline records, paper control models, supported configuration modes or static controls. '
        'Paper model rows state their scope; the matching protected tests execute independently in the same run.',
        format_table(paired),
    ]) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--scan-dir', type=Path, help='Directory with current static/ and zap/ scanner reports')
    parser.add_argument('--require-pairs', action='store_true',
                        help='Return exit 2 unless every required current pair was verified')
    args = parser.parse_args()
    entries = json.loads(CATALOG.read_text(encoding='utf-8'))
    required = set(range(1, 47))
    if ({item['id'] for item in entries} != required or
            {item['request_number'] for item in entries} != required or len(entries) != len(required)):
        raise ValueError('The topic index must list each requested topic exactly once.')
    entries.sort(key=lambda entry: entry['request_number'])
    scans = {tool: scan_result(tool, args.scan_dir) for tool in ('Bandit', 'Semgrep', 'ZAP')}

    process = subprocess.run([sys.executable, *ARGUMENTS], cwd=ROOT, capture_output=True,
                             encoding='utf-8', errors='replace', timeout=180, check=False)
    sanitized_cases = list(case_results(process.stderr))
    matches = [STATUS_PATTERN.fullmatch(line) for line in sanitized_cases]
    statuses = {match[1]: outcome(match[2]) for match in matches if match}
    summary = TOTAL_PATTERN.search(process.stderr)
    recorded_total = int(summary[1]) if summary else None

    known = {entry['id']: {test['case'] for test in entry['tests']} for entry in entries}
    pair_cases = {entry['id']: entry['pair_case'] for entry in entries if 'pair_case' in entry}
    http_observations = []
    observations = []
    comparisons = {}
    for line in process.stdout.splitlines():
        if line.startswith('SECURE_EVIDENCE '):
            observations.append(line.removeprefix('SECURE_EVIDENCE '))
        elif line.startswith('SECURE_HTTP '):
            event = json.loads(line.removeprefix('SECURE_HTTP '))
            if any(topic not in known or event['case'] not in known[topic] for topic in event['topics']):
                raise ValueError('HTTP observation references a test outside the reviewed topic mapping.')
            http_observations.append(event)
        elif line.startswith(('CONTROL_COMPARISON ', 'PAPER_CONTROL ')):
            category, payload = line.split(' ', 1)
            event = json.loads(payload)
            topic = event['topic']
            if pair_cases.get(topic) != event['case'] or topic in comparisons:
                raise ValueError('Comparison does not match a unique reviewed case.')
            module = event['case'].rsplit('.', 2)[0].replace('.', '/')
            event['naive_implementation'] = f'tests/{module}.py'
            event['test_command'] = 'python ' + ' '.join(ARGUMENTS)
            event['artifacts'] = ['secure-tests.txt']
            if category == 'PAPER_CONTROL':
                event['naive_result'] = 'Paper model observed ' + json.dumps(event['observed_baseline'], sort_keys=True)
            comparisons[topic] = event

    topics = []
    for entry in entries:
        checks = [{**check, 'status': statuses.get(check['case'], 'not recorded')} for check in entry['tests']]
        observations_for_topic = [event for event in http_observations if entry['id'] in event['topics']]
        scan = scans.get(entry.get('scan'))
        secure_status = topic_outcome(checks + ([scan] if scan else []), observations_for_topic,
                                      entry['require_http_capture'])
        comparison = comparisons.get(entry['id'])
        case_status = statuses.get(entry.get('pair_case'))
        if comparison and 'model_scope' in comparison:
            if 'secure_result' not in comparison:
                comparison['secure_result'] = (f"Mapped protected assertions {secure_status}. {entry['asserted_result']}"
                                               if secure_status == 'pass' else f"Protected checks: {secure_status}.")
                comparison['secure_http_status'] = None
            comparison['protected_http_observations'] = observations_for_topic
            comparison['protected_cases'] = [check['case'] for check in checks]
        if 'pair_scan' in entry:
            comparison = compare_static_control(entry['pair_scan'], args.scan_dir, scan)
            if comparison:
                case_status = 'pass' if comparison['control_passed'] else 'fail'
        paired_status = 'not verified'
        if case_status == 'fail' or (comparison and secure_status == 'fail'):
            paired_status = 'fail'
        elif comparison and case_status == secure_status == 'pass':
            paired_status = 'pass'
        naive_status = comparison['naive_result'] if comparison else 'no current baseline recorded'
        topics.append({**entry, 'checks': checks, 'scanner_check': scan, 'secure_status': secure_status,
                       'naive_status': naive_status, 'comparison': comparison, 'paired_status': paired_status})
    paired_passed = sum(row['paired_status'] == 'pass' for row in topics)
    paired_failed = sum(row['paired_status'] == 'fail' for row in topics)
    paired_skipped = len(topics) - paired_passed - paired_failed
    report = {
        'test_command': 'python ' + ' '.join(ARGUMENTS),
        'python': platform.python_version(), 'sqlite': sqlite3.sqlite_version,
        'application_sha256': hashlib.sha256((ROOT / 'app.py').read_bytes()).hexdigest(),
        'scope': 'Disposable SQLite, protected application on loopback, offline signed IdP fixtures.',
        'test_process_exit': process.returncode,
        'suite': {'reported_total': recorded_total, 'elapsed_seconds': float(summary[2]) if summary else None,
                  'passed': sum(status == 'pass' for status in statuses.values()),
                  'failed': sum(status == 'fail' for status in statuses.values()),
                  'skipped': sum(status == 'skip' for status in statuses.values())},
        'topics': topics, 'http_observations': http_observations, 'scans': scans,
        'paired_gate': {'status': 'pass' if paired_passed == len(topics) else 'fail',
                        'required_for_exit': args.require_pairs,
                        'recorded_comparisons': sum(row['comparison'] is not None for row in topics),
                        'passed': paired_passed, 'failed': paired_failed, 'skipped': paired_skipped},
    }
    write_artifacts(args.output_dir, report, sanitized_cases, observations, args.scan_dir)
    print(f"Suite: {report['suite']['passed']} passed, {report['suite']['failed']} failed, "
          f"{report['suite']['skipped']} skipped. Reported total: {recorded_total}.")
    print(f"Secure topics passed: {sum(row['secure_status'] == 'pass' for row in topics)}/{len(topics)}.")
    print(f"Paired acceptance gate: {report['paired_gate']['status'].upper()}; "
          f"{paired_passed} passed, {paired_failed} failed, {paired_skipped} skipped/not verified.")
    if process.returncode or recorded_total != len(statuses):
        return process.returncode or 1
    if any(status != 'pass' for status in statuses.values()) or any(row['secure_status'] != 'pass' for row in topics):
        return 1
    return 2 if args.require_pairs and paired_passed != len(topics) else 0


if __name__ == '__main__':
    raise SystemExit(main())
