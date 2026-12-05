from src.experiments.example_selector import select_examples
from src.testbed.research import read_jsonl, Facility, GroundTruth
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def test_selector_is_seeded_and_train_only():
    facilities=read_jsonl(ROOT/"datasets/d1_facilities.jsonl",Facility)
    labels=read_jsonl(ROOT/"datasets/d3_ground_truth.jsonl",GroundTruth)
    fmap={f.id:f for f in facilities}
    a=select_examples(labels,fmap,3,42); b=select_examples(labels,fmap,3,42)
    assert [x.id for x in a]==[x.id for x in b]
    assert all(x.split=="train" and fmap[x.facility_id].split=="train" for x in a)
    assert len({x.facility_id for x in a})==3
