"""Run real integration scenarios and retain only allowlisted evidence."""
import datetime
import json
import pathlib
import time

import httpx
import pytest
from botocore.client import BaseClient
from botocore.exceptions import ClientError

OUT = pathlib.Path('/tmp/simulation')
OUT.mkdir(mode=0o700, exist_ok=True)
CURRENT = 'session'


def emit(file, **record):
    record['timestamp'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with (OUT / file).open('a') as stream:
        stream.write(json.dumps(record, sort_keys=True) + '\n')
    print('\n__FAKEWS_EVIDENCE__' + json.dumps({'file': file, 'record': record}), flush=True)


class Evidence:
    def pytest_collection_modifyitems(self, items):
        for item in items:
            emit('d2_executed_scenarios.jsonl', scenario_id=item.nodeid,
                 implementation=item.location[0], line=item.location[1] + 1,
                 description=item.function.__doc__ or item.originalname,
                 expected_outcome='Assertions in the hashed scenario implementation',
                 scope='Local Docker testbed only')

    def pytest_runtest_logstart(self, nodeid, location):
        global CURRENT
        CURRENT = nodeid

    def pytest_runtest_logreport(self, report):
        emit('d3_observed_results.jsonl', scenario_id=report.nodeid,
             phase=report.when, outcome=report.outcome, duration_seconds=report.duration,
             basis='Executed pytest assertions against running services',
             detection='Not inferred from assertion success; inspect correlated audit evidence')


original_send = httpx.Client.send
original_s3 = BaseClient._make_api_call


def send(client, request, *args, **kwargs):
    started = time.monotonic()
    try:
        response = original_send(client, request, *args, **kwargs)
    except Exception as exc:
        emit('observations.jsonl', scenario_id=CURRENT, protocol='http',
             host=request.url.host, path=request.url.path, method=request.method,
             error_type=type(exc).__name__)
        raise
    emit('observations.jsonl', scenario_id=CURRENT, protocol='http',
         host=request.url.host, path=request.url.path, method=request.method,
         status=response.status_code, correlation_id=response.headers.get('X-Correlation-ID'),
         duration_seconds=time.monotonic() - started)
    if request.url.path == '/v1/audit/events' and response.status_code == 200:
        for row in response.json():
            record = row.get('record', {})
            emit('audit_evidence.jsonl', retrieved_by=CURRENT, event_id=row.get('id'),
                 created_at=row.get('created_at'), record={k: record[k] for k in
                 ('event', 'service', 'correlation_id', 'route', 'status', 'job_id') if k in record})
    return response


def s3(client, operation, params):
    if client.meta.service_model.service_name != 's3':
        return original_s3(client, operation, params)
    record = dict(scenario_id=CURRENT, protocol='s3', operation=operation,
                  bucket=params.get('Bucket'), key=params.get('Key'),
                  requested_version=params.get('VersionId'))
    try:
        result = original_s3(client, operation, params)
    except ClientError as exc:
        emit('observations.jsonl', **record,
             status=exc.response.get('ResponseMetadata', {}).get('HTTPStatusCode'),
             error_code=exc.response.get('Error', {}).get('Code'))
        raise
    emit('observations.jsonl', **record,
         status=result.get('ResponseMetadata', {}).get('HTTPStatusCode'),
         returned_version=result.get('VersionId'))
    return result


if __name__ == '__main__':
    httpx.Client.send = send
    BaseClient._make_api_call = s3
    # Explicit config/root avoids unrelated workspace merge/configuration state.
    code = pytest.main(['/scenarios', '-c', '/dev/null', '--rootdir=/scenarios',
                        '--confcutdir=/scenarios', '-q', '-s', '--tb=no',
                        '-p', 'no:cacheprovider'], plugins=[Evidence()])
    (OUT / 'exit.json').write_text(json.dumps({'pytest_exit_code': int(code)}))
    raise SystemExit(code)
