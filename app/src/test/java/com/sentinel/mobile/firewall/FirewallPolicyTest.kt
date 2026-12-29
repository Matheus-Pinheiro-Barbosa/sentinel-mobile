package com.sentinel.mobile.firewall

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class FirewallPolicyTest {
    @Test fun unknownRuleDefaultsToAllow() {
        assertEquals(RuleAction.ALLOW, FirewallPolicy().decide("missing"))
    }

    @Test fun enabledRuleReturnsConfiguredAction() {
        val policy = FirewallPolicy(listOf(FirewallRule("dns", "DNS", RuleAction.BLOCK)))
        assertEquals(RuleAction.BLOCK, policy.decide("dns"))
    }

    @Test fun disabledRuleDoesNotApply() {
        val policy = FirewallPolicy(listOf(FirewallRule("dns", "DNS", RuleAction.BLOCK, enabled = false)))
        assertEquals(RuleAction.ALLOW, policy.decide("dns"))
    }

    @Test fun duplicateIdsAreRejected() {
        val policy = FirewallPolicy()
        policy.add(FirewallRule("one", "One", RuleAction.ALLOW))
        assertThrows(IllegalArgumentException::class.java) {
            policy.add(FirewallRule("one", "Duplicate", RuleAction.BLOCK))
        }
    }
}
