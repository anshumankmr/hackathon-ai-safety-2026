"""Offline lexical retrieval with source provenance; no generated citations."""
import collections
import json
import math
import pathlib
import re


def terms(text):
    return re.findall(r'[a-z0-9]{3,}', text.lower())


class LocalIndex:
    def __init__(self, root):
        self.files = sorted(pathlib.Path(root).glob('*/records.jsonl'))
        self.records = []
        self.counts = []
        self.df = collections.Counter()
        for path in self.files:
            for line_number, line in enumerate(path.read_text().splitlines(), 1):
                row = json.loads(line)
                if not row.get('source_id') or not row.get('content_hash'):
                    raise ValueError(f'Missing source provenance: {path}:{line_number}')
                row = {**row, 'locator': f'{path.parent.name}/records.jsonl:{line_number}'}
                self.records.append(row)
                count = collections.Counter(terms((row.get('title') or '') + ' ' + (row.get('description') or '')))
                self.counts.append(count)
                self.df.update(count.keys())
        if not self.records:
            raise ValueError('No imported knowledge-base records')
        self.mean_length = sum(sum(c.values()) for c in self.counts) / len(self.counts) or 1

    @staticmethod
    def citation(row):
        return {k: row.get(k) for k in ('source_id', 'reference_id', 'title', 'source_url',
                'source_version', 'content_hash', 'locator', 'category')}

    def exact(self, source, reference):
        matches = [r for r in self.records if r['source_id'] == source and r.get('reference_id') == reference]
        if len(matches) != 1:
            raise ValueError(f'Expected one source reference: {source}:{reference}; found {len(matches)}')
        return self.citation(matches[0])

    def search(self, query, limit=5, categories=None):
        scores = []
        for row, count in zip(self.records, self.counts):
            if categories and row.get('category') not in categories:
                continue
            score = 0.0
            length = sum(count.values())
            for term in set(terms(query)):
                frequency = count.get(term, 0)
                if frequency:
                    idf = math.log(1 + (len(self.records) - self.df[term] + .5) / (self.df[term] + .5))
                    score += idf * frequency * 2.2 / (frequency + 1.2 * (.25 + .75 * length / self.mean_length))
            if score:
                scores.append((score, row))
        scores.sort(key=lambda pair: (-pair[0], pair[1]['locator']))
        return [{**self.citation(row), 'relevance_score': round(score, 6),
                 'relationship': 'lexical_relevance_only'} for score, row in scores[:limit]]
