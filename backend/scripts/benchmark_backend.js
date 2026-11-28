import { check } from 'k6';
import http from 'k6/http';
import exec from 'k6/execution';

const fixture = JSON.parse(open(__ENV.KEEP_ROLLIN_BENCHMARK_FIXTURE));
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(fixture.base)) {
  throw new Error('Use a disposable loopback instance');
}

const requests = fixture.lots.length;
export const options = {
  scenarios: {
    catalog: { executor: 'shared-iterations', exec: 'catalog', vus: 3, iterations: requests },
    availability: {
      executor: 'shared-iterations', exec: 'availability', vus: 3, iterations: requests,
    },
    booking: { executor: 'shared-iterations', exec: 'book', vus: 3, iterations: requests },
  },
  thresholds: {
    'http_req_duration{scenario:catalog}': ['p(95)<=300'],
    'http_req_duration{scenario:availability}': ['p(95)<=300'],
    'http_req_duration{scenario:booking}': ['p(95)<=500'],
    checks: ['rate==1'],
  },
};

const origin = 'http://' + fixture.domain;

export function catalog() {
  const response = http.get(fixture.base + '/api/v1/public/lots?limit=20', {
    headers: { Host: fixture.domain },
  });
  check(response, { 'catalog contains lots': result => result.status === 200 && !!result.json('items.0.id') });
}

export function availability() {
  const lot = fixture.lots[exec.scenario.iterationInTest];
  const from = encodeURIComponent(fixture.start);
  const to = encodeURIComponent(fixture.end);
  const result = http.get(fixture.base + '/api/v1/public/lots/' + lot.slug + '/availability?from=' + from + '&to=' + to, {
    headers: { Host: fixture.domain },
  });
  check(result, { 'availability contains intervals': response => response.status === 200 && Array.isArray(response.json('busy')) });
}

export function book() {
  const lot = fixture.lots[exec.scenario.iterationInTest];
  const response = http.post(fixture.base + '/api/v1/rentals', JSON.stringify({
    lot_id: lot.id,
    variant_id: lot.variant,
    start_time: fixture.start,
    end_time: fixture.end,
  }), {
    headers: {
      Host: fixture.domain,
      Origin: origin,
      'Sec-Fetch-Site': 'same-origin',
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + fixture.token,
      'Idempotency-Key': lot.id,
    },
  });
  check(response, { 'confirmed booking': result => result.status === 201 && result.json('status') === 'booked' });
}
