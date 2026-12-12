# Ansible hook (config push) — stub
"Queue auto-fix" on a failed compliance item writes a JSON job to `data/ansible_queue/` and opens a Standard change for approval.
A runner (not in the MVP) should: watch the queue, wait for the linked change to be Approved, run
`ansible-playbook ansible/playbooks/<playbook>.yml -l <ip>` and post the result back to the ticket/compliance item.
Suggested content sources: DISA STIG Ansible content (public.cyber.mil), ansible-lockdown (CIS/STIG roles for RHEL/Ubuntu/Windows),
cisco.ios / paloaltonetworks.panos / f5networks.f5_modules / junipernetworks.junos collections.
