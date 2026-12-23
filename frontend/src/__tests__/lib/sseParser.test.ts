import { describe, expect, it } from 'vitest';
import { parseSSEChunk, type SSEFrame } from '../../hooks/useScanProgress';

function feed(chunks: string[]): { frames: SSEFrame[]; rest: string } {
  const frames: SSEFrame[] = [];
  let rest = '';
  for (const chunk of chunks) rest = parseSSEChunk(rest + chunk, (f) => frames.push(f));
  return { frames, rest };
}

const stream = 'event: progress\r\ndata: {"pct": 10}\r\n\r\n: ping\r\n\r\nevent: complete\r\ndata: {"pct": 100}\r\n\r\n';

describe('parseSSEChunk', () => {
  it('gives the same frames wherever the network splits the stream', () => {
    const whole = feed([stream]);
    expect(whole.frames).toEqual([
      { event: 'progress', data: '{"pct": 10}' },
      { event: 'complete', data: '{"pct": 100}' },
    ]);
    for (let i = 1; i < stream.length; i++) {
      expect(feed([stream.slice(0, i), stream.slice(i)])).toEqual(whole);
    }
  });

  it('keeps an unfinished frame for the next chunk', () => {
    expect(feed(['event: progress\ndata: {"pc']).rest).toBe('event: progress\ndata: {"pc');
  });
});
