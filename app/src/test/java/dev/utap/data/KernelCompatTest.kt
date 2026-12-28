package dev.utap.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelCompatTest {
    @Test fun linux419UsesCompatibilityEngine() {
        assertFalse(kernelSupportsEcapture("4.19.157-perf-g1654c70ffa72"))
        assertFalse(kernelSupportsEcapture("5.4.200"))
    }

    @Test fun kernel55AndNewerUseBundledEcapture() {
        assertTrue(kernelSupportsEcapture("5.5.0"))
        assertTrue(kernelSupportsEcapture("5.10.237-Fuutao"))
        assertTrue(kernelSupportsEcapture("6.6.30"))
        assertTrue(kernelSupportsEcapture("7.3.5"))
    }

    @Test fun unknownKernelKeepsBundledDefault() {
        assertTrue(kernelSupportsEcapture(""))
        assertTrue(kernelSupportsEcapture("unknown"))
    }
}
