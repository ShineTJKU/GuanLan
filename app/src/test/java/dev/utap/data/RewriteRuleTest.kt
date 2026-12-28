package dev.utap.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RewriteRuleTest {
    @Test fun codecRoundTripsRules() {
        val rules = listOf(
            RewriteRule(
                id = "r1", name = "demo", enabled = true, host = "example.com",
                direction = "response", find = "Example Domain", replace = "改写成功",
            ),
            RewriteRule(
                id = "r2", name = "request", enabled = false, host = "*.example.org",
                direction = "request", find = "old", replace = "new",
            ),
        )
        val encoded = RewriteRuleCodec.encodeArray(rules)
        assertEquals(rules, RewriteRuleCodec.decodeArray(encoded))
        val proxy = RewriteRuleCodec.toProxyJson(rules)
        assertTrue(proxy.contains("\"rules\""))
        assertTrue(proxy.contains("*.example.org"))
    }

    @Test fun invalidStoredRulesAreIgnored() {
        assertTrue(RewriteRuleCodec.decodeArray("not json").isEmpty())
        assertTrue(RewriteRuleCodec.decodeArray("[]").isEmpty())
    }

    @Test fun validRuleRequiresHostFindDirectionAndEnabled() {
        val base = RewriteRule(host = "example.com", find = "old", replace = "new")
        assertTrue(base.isValidForProxy())
        assertFalse(base.copy(enabled = false).isValidForProxy())
        assertFalse(base.copy(host = "").isValidForProxy())
        assertFalse(base.copy(host = "*").isValidForProxy())
        assertFalse(base.copy(host = "bad host").isValidForProxy())
        assertFalse(base.copy(find = "").isValidForProxy())
        assertFalse(base.copy(direction = "other").isValidForProxy())
    }
}
