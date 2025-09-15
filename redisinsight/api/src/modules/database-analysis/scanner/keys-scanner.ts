import { chunk } from 'lodash';
import { Injectable, Logger } from '@nestjs/common';
import { getTotalKeys } from 'src/modules/redis/utils';
import { KeyInfoProvider } from 'src/modules/database-analysis/scanner/key-info/key-info.provider';
import {
  RedisClient,
  RedisClientConnectionType,
  RedisClientNodeRole,
} from 'src/modules/redis/client';
import { ScanFilter } from 'src/modules/database-analysis/models/scan-filter';

@Injectable()
export class KeysScanner {
  private logger = new Logger('KeysScanner');

  constructor(private readonly keyInfoProvider: KeyInfoProvider) {}

  async scan(client: RedisClient, opts: { filter: ScanFilter }) {
    let nodes = [];

    if (client.getConnectionType() === RedisClientConnectionType.CLUSTER) {
      nodes = await client.nodes(RedisClientNodeRole.PRIMARY);
    } else {
      nodes = [client];
    }

    return Promise.all(nodes.map((node) => this.nodeScan(node, opts)));
  }

  async nodeScan(client: RedisClient, opts: { filter: ScanFilter }) {
    const total = await getTotalKeys(client);
    let indexes: string[];
    let libraries: string[];

    try {
      indexes = (await client.sendCommand(['FT._LIST'], {
        replyEncoding: 'utf8',
      })) as string[];
    } catch (err) {
      // Ignore errors
    }

    try {
      libraries = (await client.sendCommand(['TFUNCTION', 'LIST'], {
        replyEncoding: 'utf8',
      })) as string[];
    } catch (err) {
      // Ignore errors
    }

    let keys = [];
    const COUNT = Math.min(2000, opts.filter.count);
    let scanned = 0;
    let cursor: number;

    while (scanned < opts.filter.count && cursor !== 0) {
      const [cursorResp, keysResp] = (await client.sendCommand([
        'scan',
        cursor || 0,
        'count',
        COUNT,
        ...opts.filter.getScanArgsArray(),
      ])) as [string, Buffer[]];

      cursor = parseInt(cursorResp, 10) || 0;
      scanned += COUNT;
      keys = keys.concat(keysResp);
    }

    // TODO: scan-filter.ts: count is hardcoded to 10_000 while it can work up to millions. Expose that number somewhere.
    let sizes = [];
    let types = [];
    let ttls = [];

    let batchKeys = chunk(keys, 10_000);
    let batchCount = 0;
    for (let batch of batchKeys) {
      batchCount += 1;
      const [_sizes, _types, _ttls] = await Promise.all([
        client.sendPipeline(
          batch.map((key) => ['memory', 'usage', key, 'samples', '0']),
        ),
        client.sendPipeline(
          batch.map((key) => ['type', key]),
          { replyEncoding: 'utf8' },
        ),
        client.sendPipeline(batch.map((key) => ['ttl', key])),
      ]);
      sizes = sizes.concat(_sizes);
      types = types.concat(_types);
      ttls = ttls.concat(_ttls);

      this.logger.debug(
        'First Pass: Key scan batch processed',
        { batch: batchCount, totalBatches: batchKeys.length }
      );
    }

    batchCount = 0;
    batchKeys = chunk(keys, 30_000);
    let lengths = [];
    for (let batch of batchKeys) {
      batchCount += 1;
      lengths = lengths.concat(await Promise.all(
        batch.map(async (key, i) => {
          const strategy = this.keyInfoProvider.getStrategy(
            types[i][1] as string,
          );
          return strategy.getLengthSafe(client, key);
        }),
      ));
      this.logger.debug(
        'Second Pass: Key scan batch processed',
        { batch: batchCount, totalBatches: batchKeys.length }
      );
    }

    const nodeKeys = [];
    for (let i = 0; i < keys.length; i += 1) {
      nodeKeys.push({
        name: keys[i],
        memory: sizes[i][0] ? null : sizes[i][1],
        length: lengths[i],
        type: types[i][0] ? 'N/A' : types[i][1],
        ttl: ttls[i][0] ? -2 : ttls[i][1],
      });
    }

    return {
      keys: nodeKeys,
      indexes,
      libraries,
      progress: {
        total,
        scanned: opts.filter.count,
        processed: nodeKeys.length,
      },
      client,
    };
  }
}
