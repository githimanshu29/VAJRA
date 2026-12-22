import { parentPort } from 'node:worker_threads';
import type { ChatMessage } from '@vajra/shared-types';
import {
  InspectionSizeLimitError,
  inspectChatMessages,
  inspectText,
  type MessageInspectionResult,
} from './inspect.js';
import type { PiiInspectionResult } from '@vajra/shared-types';

type WorkerRequest =
  | {
      readonly id: number;
      readonly kind: 'text';
      readonly text: string;
      readonly maxInspectionChars: number;
    }
  | {
      readonly id: number;
      readonly kind: 'messages';
      readonly messages: readonly ChatMessage[];
      readonly maxInspectionChars: number;
    };

type WorkerResponse =
  | {
      readonly kind: 'ready';
    }
  | {
      readonly id: number;
      readonly ok: true;
      readonly result: PiiInspectionResult | MessageInspectionResult[];
    }
  | {
      readonly id: number;
      readonly ok: false;
      readonly code: 'size_limit' | 'worker_error';
      readonly observedChars?: number;
      readonly maxChars?: number;
    };

const port = parentPort;
if (port === null) {
  throw new Error('inspection-worker must run inside a worker_threads Worker.');
}

port.on('message', (req: WorkerRequest) => {
  let response: WorkerResponse;
  try {
    if (req.kind === 'text') {
      response = {
        id: req.id,
        ok: true,
        result: inspectText(req.text, { maxInspectionChars: req.maxInspectionChars }),
      };
    } else {
      response = {
        id: req.id,
        ok: true,
        result: inspectChatMessages(req.messages, { maxInspectionChars: req.maxInspectionChars }),
      };
    }
  } catch (err) {
    // Never include raw input text or finding contents in worker error payloads.
    if (err instanceof InspectionSizeLimitError) {
      response = {
        id: req.id,
        ok: false,
        code: 'size_limit',
        observedChars: err.observedChars,
        maxChars: err.maxChars,
      };
    } else {
      response = { id: req.id, ok: false, code: 'worker_error' };
    }
  }
  port.postMessage(response);
});

port.postMessage({ kind: 'ready' });
