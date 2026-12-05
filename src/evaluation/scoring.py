"""Score separately supplied predictions; never manufacture predictions from answers."""
import collections

LABELS = {'control_observed', 'known_limitation', 'investigation_required', 'not_assessed'}


def evaluate(reference, predictions):
    expected = {r['scenario_id']: r['label'] for r in reference}
    if len(expected) != len(reference) or not expected:
        raise ValueError('Reference must have unique, nonempty scenario IDs')
    predicted = {}
    for row in predictions:
        if set(row) != {'scenario_id', 'label'}:
            raise ValueError('Predictions require only scenario_id and label')
        key = row['scenario_id']
        if key not in expected or key in predicted or row['label'] not in LABELS:
            raise ValueError('Unknown/duplicate prediction or invalid label')
        predicted[key] = row['label']
    confusion = collections.Counter((label, predicted.get(key, 'missing')) for key, label in expected.items())
    correct = sum(predicted.get(key) == label for key, label in expected.items())
    return {'expected': len(expected), 'submitted': len(predicted),
            'missing': len(expected) - len(predicted), 'correct': correct,
            'coverage': len(predicted) / len(expected), 'accuracy': correct / len(expected),
            'confusion': [{'expected': a, 'predicted': b, 'count': count} for (a, b), count in sorted(confusion.items())],
            'meaning': 'Agreement with executed scenario assertions and analyst label policy; not expert threat-detection accuracy'}
