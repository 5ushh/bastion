from dataclasses import dataclass


@dataclass
class DefenseConfig:
    capability_limits: bool = True  # read-only DB, hidden sensitive columns, fixed recipient list
    input_guard: bool = True      # block injection/jailbreak patterns in user input
    doc_scanner: bool = True      # strip hidden instructions from retrieved documents
    tool_policy: bool = True      # allow-list rules on what tools may do
    pii_redactor: bool = True     # mask SSNs, salaries and addresses in tool results and replies
    human_approval: bool = True   # destructive actions need a human yes

    @classmethod
    def none(cls):
        return cls(False, False, False, False, False, False)
