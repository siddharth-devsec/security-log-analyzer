import re


SSH_FAILED_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r".*sshd\[\d+\]: Failed password for "
    r"(?:invalid user )?(?P<username>\S+)"
    r" from (?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
)


SSH_SUCCESS_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r".*sshd\[\d+\]: Accepted password for "
    r"(?P<username>\S+)"
    r" from (?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_log_line(line):
    line = line.strip()

    failed_match = SSH_FAILED_PATTERN.search(line)

    if failed_match:
        return {
            "timestamp": failed_match.group("timestamp"),
            "event_type": "SSH_LOGIN_FAILED",
            "username": failed_match.group("username"),
            "source_ip": failed_match.group("source_ip"),
            "status": "failed"
        }

    success_match = SSH_SUCCESS_PATTERN.search(line)

    if success_match:
        return {
            "timestamp": success_match.group("timestamp"),
            "event_type": "SSH_LOGIN_SUCCESS",
            "username": success_match.group("username"),
            "source_ip": success_match.group("source_ip"),
            "status": "success"
        }

    return None


def parse_log_file(file_path):
    events = []

    with open(file_path, "r", encoding="utf-8") as log_file:
        for line in log_file:
            event = parse_log_line(line)

            if event:
                events.append(event)

    return events

APACHE_PATTERN = re.compile(
    r'^(?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})'
    r'\s+-\s+-\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\w+)\s+'
    r'(?P<path>\S+)\s+'
    r'HTTP/(?P<http_version>[\d.]+)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\d+)'
)


def parse_apache_line(line):
    line = line.strip()

    match = APACHE_PATTERN.search(line)

    if not match:
        return None

    return {
        "timestamp": match.group("timestamp"),
        "event_type": "HTTP_REQUEST",
        "source_ip": match.group("source_ip"),
        "method": match.group("method"),
        "path": match.group("path"),
        "status_code": int(match.group("status")),
        "response_size": int(match.group("size"))
    }


def parse_apache_file(file_path):
    events = []

    with open(file_path, "r", encoding="utf-8") as log_file:

        for line in log_file:
            event = parse_apache_line(line)

            if event:
                events.append(event)

    return events