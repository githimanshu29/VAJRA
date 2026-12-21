// VAJRA Phase 7 k6 load & soak template (run with `k6 run tests/load/sentinel-k6.js`).
// Pass TARGET_URL and VAJRA_API_KEY via environment variables — NEVER hardcode real keys.
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '30s', target: 10 },
    { duration: '1m', target: 25 },
    { duration: '30s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<250'],
  },
};

const BASE_URL = __ENV.TARGET_URL || 'http://127.0.0.1:3000';
const API_KEY = __ENV.VAJRA_API_KEY || '';

export default function () {
  const live = http.get(`${BASE_URL}/health/live`);
  check(live, { 'live 200': (r) => r.status === 200 });

  if (API_KEY) {
    const res = http.post(
      `${BASE_URL}/v1/chat/completions`,
      JSON.stringify({
        model: 'auto',
        messages: [{ role: 'user', content: 'Check PAN ABCPZ1234K cleanly.' }],
        metadata: { purpose: 'load_test' },
      }),
      {
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${API_KEY}`,
        },
      },
    );
    check(res, {
      'protected response ok or fail-closed': (r) =>
        r.status === 200 || r.status === 403 || r.status === 429 || r.status === 503,
    });
  }
  sleep(0.2);
}
