import { describe, expect, it } from 'vitest';
import { HARError, harValidator } from '../src/har-validator.js';

describe('har-validator drop-in compatibility shim', () => {
  it('resolves valid HAR 1.2 payloads and rejects invalid payloads with HARError', async () => {
    const valid = {
      log: {
        version: '1.2',
        creator: { name: 'har-kit', version: '0.1.3' },
        entries: [],
      },
    };
    await expect(harValidator.har(valid)).resolves.toEqual(valid);
    await expect(harValidator.log(valid.log)).resolves.toEqual(valid.log);
    await expect(harValidator.har({ log: { version: '9.9' } })).rejects.toBeInstanceOf(HARError);
  });
});
