"""Deterministic synthetic binary classifier, exported without external models."""
import hashlib
import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
import onnxruntime as ort

MAX_BYTES = 1_000_000

def generate(seed=42):
    rng = np.random.default_rng(seed)
    x = rng.normal(size=(128, 4)).astype(np.float32)
    y = (x.sum(axis=1, keepdims=True) > 0).astype(np.float32)
    w1 = rng.normal(0, .3, (4, 8)).astype(np.float32)
    b1 = np.zeros(8, np.float32)
    w2 = rng.normal(0, .3, (8, 1)).astype(np.float32)
    b2 = np.zeros(1, np.float32)
    for _ in range(100):
        z = x @ w1 + b1
        h = np.maximum(z, 0)
        p = 1 / (1 + np.exp(-(h @ w2 + b2)))
        d = (p - y) / len(x)
        dh = (d @ w2.T) * (z > 0)
        w2 -= .2 * h.T @ d
        b2 -= .2 * d.sum(0)
        w1 -= .2 * x.T @ dh
        b1 -= .2 * dh.sum(0)
    nodes = [helper.make_node("MatMul", ["features", "w1"], ["a"]),
             helper.make_node("Add", ["a", "b1"], ["b"]),
             helper.make_node("Relu", ["b"], ["h"]),
             helper.make_node("MatMul", ["h", "w2"], ["c"]),
             helper.make_node("Add", ["c", "b2"], ["logit"]),
             helper.make_node("Sigmoid", ["logit"], ["probability"])]
    graph = helper.make_graph(nodes, "synthetic-mlp",
        [helper.make_tensor_value_info("features", TensorProto.FLOAT, [None, 4])],
        [helper.make_tensor_value_info("probability", TensorProto.FLOAT, [None, 1])],
        [numpy_helper.from_array(v, n) for n, v in [("w1", w1), ("b1", b1), ("w2", w2), ("b2", b2)]])
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=9)
    onnx.checker.check_model(model)
    data = model.SerializeToString()
    assert len(data) < MAX_BYTES
    return data

def digest(data):
    return hashlib.sha256(data).hexdigest()

def verify(data, expected):
    if len(data) >= MAX_BYTES or digest(data) != expected:
        raise ValueError("Artifact integrity verification failed")
    try:
        onnx.checker.check_model(onnx.load_model_from_string(data))
    except Exception:
        raise ValueError("Artifact is not a valid ONNX graph") from None

def predict(data, features):
    options = ort.SessionOptions()
    options.intra_op_num_threads = options.inter_op_num_threads = 1
    session = ort.InferenceSession(data, sess_options=options, providers=["CPUExecutionProvider"])
    return session.run(None, {"features": np.asarray([features], dtype=np.float32)})[0].item()
