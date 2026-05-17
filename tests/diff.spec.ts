import { parseAddedLines, estimateTokens, totalTokens, toChangedFile } from '../src/diff';

describe('parseAddedLines', () => {
  it('returns an empty map for empty patch', () => {
    expect(parseAddedLines('').size).toBe(0);
    expect(parseAddedLines(undefined).size).toBe(0);
  });

  it('parses added lines and resets on each hunk', () => {
    const patch = `@@ -10,3 +10,3 @@
 ctx1
+added at 11
-removed
@@ -50,2 +60,2 @@
+added at 60
 ctx`;
    const map = parseAddedLines(patch);
    expect(map.get(11)).toBe('added at 11');
    expect(map.get(60)).toBe('added at 60');
    expect(map.size).toBe(2);
  });

  it('skips +++ / --- file headers', () => {
    const patch = `--- a/old
+++ b/new
@@ -1,1 +1,2 @@
+real add`;
    const map = parseAddedLines(patch);
    expect(map.get(1)).toBe('real add');
    expect(map.size).toBe(1);
  });

  it('handles hunks without comma in range', () => {
    const patch = `@@ -1 +5 @@
+added at 5`;
    expect(parseAddedLines(patch).get(5)).toBe('added at 5');
  });
});

describe('estimateTokens / totalTokens', () => {
  it('estimates token count by char/4', () => {
    expect(estimateTokens('a')).toBe(1);
    expect(estimateTokens('abcd')).toBe(1);
    expect(estimateTokens('abcde')).toBe(2);
  });

  it('aggregates across files including filename and empty patch', () => {
    const a = toChangedFile({ filename: 'a.ts', patch: '+ hello' });
    const b = toChangedFile({ filename: 'b.ts' }); // no patch
    expect(totalTokens([a, b])).toBeGreaterThan(0);
  });
});

describe('toChangedFile', () => {
  it('defaults status to modified and counts to 0', () => {
    const cf = toChangedFile({ filename: 'x.ts' });
    expect(cf.status).toBe('modified');
    expect(cf.additions).toBe(0);
    expect(cf.deletions).toBe(0);
    expect(cf.patch).toBe('');
  });

  it('passes through provided values', () => {
    const cf = toChangedFile({
      filename: 'x.ts',
      patch: '@@ -1 +1 @@\n+abc',
      status: 'added',
      additions: 5,
      deletions: 2,
    });
    expect(cf.status).toBe('added');
    expect(cf.additions).toBe(5);
    expect(cf.deletions).toBe(2);
    expect(cf.addedLines.get(1)).toBe('abc');
  });
});
