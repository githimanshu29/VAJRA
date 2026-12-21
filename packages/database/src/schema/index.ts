import * as enums from './enums.js';
import * as lexiconTables from './lexicon-tables.js';
import * as tables from './tables.js';

export * from './enums.js';
export * from './lexicon-tables.js';
export * from './tables.js';

export const schema = {
  ...enums,
  ...tables,
  ...lexiconTables,
};
