package com.sentinel.mobile.firewall

enum class RuleAction { ALLOW, BLOCK }

data class FirewallRule(
    val id: String,
    val label: String,
    val action: RuleAction,
    val enabled: Boolean = true
)

class FirewallPolicy(initialRules: List<FirewallRule> = emptyList()) {
    private val rules = initialRules.toMutableList()

    fun allRules(): List<FirewallRule> = rules.toList()

    fun add(rule: FirewallRule) {
        require(rules.none { it.id == rule.id }) { "Rule id already exists" }
        rules += rule
    }

    fun remove(id: String) {
        rules.removeAll { it.id == id }
    }

    fun decide(ruleId: String): RuleAction =
        rules.firstOrNull { it.id == ruleId && it.enabled }?.action ?: RuleAction.ALLOW
}
