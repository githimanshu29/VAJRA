import * as approvalTables from './approval-tables.js';
import * as cortexTables from './cortex-tables.js';
import * as deletionTables from './deletion-tables.js';
import * as enums from './enums.js';
import * as ledgerTables from './ledger-tables.js';
import * as lexiconTables from './lexicon-tables.js';
import * as providerPolicyTables from './provider-policy-tables.js';
import * as tables from './tables.js';

export * from './approval-tables.js';
export * from './cortex-tables.js';
export * from './deletion-tables.js';
export * from './enums.js';
export * from './ledger-tables.js';
export * from './lexicon-tables.js';
export * from './provider-policy-tables.js';
export * from './tables.js';

export const schema = {
  ...approvalTables,
  ...cortexTables,
  ...deletionTables,
  ...enums,
  ...ledgerTables,
  ...lexiconTables,
  ...providerPolicyTables,
  ...tables,
};
