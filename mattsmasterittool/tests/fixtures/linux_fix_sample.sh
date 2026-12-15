#!/usr/bin/env bash
###############################################################################
# Bash Remediation Script generated from evaluation of SYNTHETIC test profile
###############################################################################

###############################################################################
# BEGIN fix (1 / 4) for 'xccdf_org.ssgproject.content_rule_package_aide_installed'
###############################################################################
(>&2 echo "Remediating rule 1/4: 'xccdf_org.ssgproject.content_rule_package_aide_installed'"); (
if ! rpm -q --quiet "aide" ; then
    dnf install -y "aide"
fi

) # END fix for 'xccdf_org.ssgproject.content_rule_package_aide_installed'

###############################################################################
# BEGIN fix (2 / 4) for 'xccdf_org.ssgproject.content_rule_sshd_set_idle_timeout'
###############################################################################
(>&2 echo "Remediating rule 2/4: 'xccdf_org.ssgproject.content_rule_sshd_set_idle_timeout'"); (
sshd_idle_timeout_value='600'
echo "ClientAliveInterval $sshd_idle_timeout_value" >> /etc/ssh/sshd_config

) # END fix for 'xccdf_org.ssgproject.content_rule_sshd_set_idle_timeout'

###############################################################################
# BEGIN fix (3 / 4) for 'xccdf_org.ssgproject.content_rule_configure_crypto_policy'
###############################################################################
(>&2 echo "Remediating rule 3/4: 'xccdf_org.ssgproject.content_rule_configure_crypto_policy'"); (
var_system_crypto_policy='FIPS'
update-crypto-policies --set $var_system_crypto_policy

) # END fix for 'xccdf_org.ssgproject.content_rule_configure_crypto_policy'

###############################################################################
# BEGIN fix (4 / 4) for 'xccdf_org.ssgproject.content_rule_bash_only_rule'
###############################################################################
(>&2 echo "Remediating rule 4/4: 'xccdf_org.ssgproject.content_rule_bash_only_rule'"); (
echo "bash-only fix"

) # END fix for 'xccdf_org.ssgproject.content_rule_bash_only_rule'
