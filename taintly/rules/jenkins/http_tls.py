"""Recognize an explicit TLS option on a source-owned Jenkins step call."""

from taintly.rules.jenkins.step_boolean_option import JenkinsStepBooleanOptionPattern


class HttpRequestTLSOptionPattern(JenkinsStepBooleanOptionPattern):
    def __init__(self) -> None:
        super().__init__("httpRequest", "ignoreSslErrors", label="HTTP Request", target=True)
