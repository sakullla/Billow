"""Check the two generations of controls and compute the predeclared 60-wave metrics."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parent / 'evidence'
CONTROLS = EVIDENCE / 'smart-soak-extended'
FINAL = EVIDENCE / 'smart-final-e03c4f25'


def load(path):
    return json.loads(path.read_text())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def metrics(run, limits):
    workload = run['workload']
    samples = run['samples']
    require(workload['cycles'] == 60 and workload['perCycle'] == 240 and workload['churnCycles'] == 40
            and workload['repeatCycles'] == 20 and workload['repeatWindowRequests'] == 480, 'different workload')
    require([x['phase'] for x in samples] == ['ready', 'idle'] + ['active', 'quiet'] * 60 + ['end'],
            'incomplete sample series')
    require(run['receipts'] == sum(run['receiptsByExit'].values()) == workload['expected'] == limits['uniqueReceipts'],
            'missing or unattributed receipt')
    require(len(run['failures']) == limits['failures'] and run['duplicateIds'] == limits['duplicates'],
            'failure or duplicate')
    require(all(a['elapsed'] < b['elapsed'] and a['cpuSecs'] <= b['cpuSecs'] for a, b in zip(samples, samples[1:])),
            'non-monotonic sample clock')
    require(all(s['rssBytes'] > 0 and s['diskRows'] >= 0 and s['stateBytes'] >= 0 for s in samples),
            'invalid resource reading')
    quiet = [s for s in samples if s['phase'] == 'quiet']
    require(max(x['openConnections'] for x in quiet) == limits['quietOpenConnections'], 'live quiet connections')
    max_rows = max(s['diskRows'] for s in samples)
    max_bytes = max(s['stateBytes'] for s in samples)
    # All state files together upper-bound each history file at the sampled instants.
    if run['policy'] == 'smart':
        require(max_rows <= limits['smartMaxDiskRows'], 'sampled disk row budget')
        require(max_bytes <= limits['smartMaxHistoryFileBytes'], 'sampled file size cannot be bounded by total state')
    repeat = [s['rssBytes'] for s in quiet[-workload['repeatCycles']:]]
    return {
        'receipts': run['receipts'], 'durationSec': samples[-1]['elapsed'], 'cpuSec': samples[-1]['cpuSecs'],
        'peakSampleRss': max(s['rssBytes'] for s in samples), 'endRss': samples[-1]['rssBytes'],
        'firstQuietRss': quiet[0]['rssBytes'], 'churnLastQuietRss': quiet[39]['rssBytes'],
        'repeatFirstRss': repeat[0], 'repeatLastRss': repeat[-1], 'repeatMinRss': min(repeat),
        'repeatMaxRss': max(repeat), 'repeatDelta': repeat[-1] - repeat[0],
        'rises': sum(b > a for a, b in zip(repeat, repeat[1:])), 'falls': sum(b < a for a, b in zip(repeat, repeat[1:])),
        'repeatCpuSec': round(quiet[-1]['cpuSecs'] - quiet[39]['cpuSecs'], 2), 'endFiles': samples[-1]['stateFiles'],
        'sampleMaxRows': max_rows, 'sampleMaxStateBytes': max_bytes, 'endStateBytes': samples[-1]['stateBytes'],
        'probes': len(run['healthProbeTimes']), 'idleCpuSec': [round(samples[1]['cpuSecs'] - samples[0]['cpuSecs'], 2),
            round(samples[-1]['cpuSecs'] - quiet[-1]['cpuSecs'], 2)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, default=FINAL / 'macos-soak-extended.json')
    parser.add_argument('--candidate-sha256', default=load(FINAL / 'identity.json')['builds']['macos']['sha256'])
    args = parser.parse_args()
    protocol = load(CONTROLS / 'protocol.json')
    frozen = load(CONTROLS / 'frozen.json')
    history = load(CONTROLS / 'readiness-history.json')
    original = CONTROLS / 'original.py'
    ready = HERE / 'soak-extended.py'
    require(frozen['predeclared'] == protocol and digest(original) == protocol['fixtureSha256'], 'original fixture or protocol')
    require(digest(ready) == history['readyFixtureSha256'], 'readiness fixture changed')
    before, start, after = original.read_text().partition("            await sample('ready')")
    changed = ready.read_text()
    require(start and changed.startswith(before) and changed.endswith(start + after), 'workload changed after readiness')
    baseline = load(EVIDENCE / 'smart-loopback-baseline.json')['build']['sha256']
    environment = None
    output = {}
    for policy in ('url-test', 'fixed', 'smart'):
        paths = [(args.candidate, ready, args.candidate_sha256)] if policy == 'smart' else [
            (CONTROLS / (policy + '.json'), original, baseline), (CONTROLS / ('ready-' + policy + '.json'), ready, baseline)]
        for path, script, binary in paths:
            data = load(path)
            require(data['policy'] == policy and data['binarySha256'] == binary and data['fixtureSha256'] == digest(script),
                    f'identity mismatch in {path}')
            if script == original:
                require(digest(path) == frozen['controls'][policy]['sha256'], f'original control changed: {policy}')
            reference = (data['platform'], data['workload'])
            if environment is None:
                environment = reference
            require(reference == environment, f'incomparable environment or workload: {path}')
            output[path.stem] = metrics(data, protocol['predeclaredChecks'])
    print(json.dumps(output, indent=2))


if __name__ == '__main__':
    main()
