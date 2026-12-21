"""Capture OpenAI Agents SDK spans for: nhi-probe trace -input openai-agents=FILE

Add to your agent program:

    from openai_agents_capture import JSONLSpanWriter
    from agents import add_trace_processor
    add_trace_processor(JSONLSpanWriter("raw/openai-agents.jsonl"))

Each finished span is appended as one line of span.export(). Function spans
include the tool arguments, which can contain secrets, so redact before
committing:

    nhi-probe redact -in raw/openai-agents.jsonl -out captures/openai-agents/run1.jsonl
"""
import json
import threading

from agents.tracing.processor_interface import TracingProcessor


class JSONLSpanWriter(TracingProcessor):
    def __init__(self, path):
        self._file = open(path, "a", encoding="utf-8")
        self._lock = threading.Lock()

    def on_trace_start(self, trace):
        pass

    def on_trace_end(self, trace):
        pass

    def on_span_start(self, span):
        pass

    def on_span_end(self, span):
        data = span.export()
        if not data:
            return
        line = json.dumps(data, default=str)
        with self._lock:
            self._file.write(line + "\n")
            self._file.flush()

    def force_flush(self):
        with self._lock:
            self._file.flush()

    def shutdown(self):
        with self._lock:
            self._file.close()
