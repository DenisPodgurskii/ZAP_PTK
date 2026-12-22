/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.ptktest;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.zaproxy.addon.dev.TestDirectory;
import org.zaproxy.addon.dev.TestProxyServer;

class ExtensionPtkTestUnitTest {

    @Test
    void shouldAddAndRemoveDirectory() {
        TestProxyServer server = mock(TestProxyServer.class);
        ExtensionPtkTest ext = new ExtensionPtkTest(() -> Optional.of(server));

        ext.postInit();
        ext.postInit();
        ext.unload();

        ArgumentCaptor<TestDirectory> dir = ArgumentCaptor.forClass(TestDirectory.class);
        verify(server, times(1)).addDirectory(eq(""), dir.capture());
        assertEquals("ptk", dir.getValue().getName());
        verify(server).removeDirectory("ptk");
        assertTrue(ext.canUnload());
    }

    @Test
    void shouldDoNothingWithoutDevServer() {
        ExtensionPtkTest ext = new ExtensionPtkTest(Optional::empty);

        assertDoesNotThrow(ext::postInit);
        assertDoesNotThrow(ext::unload);
    }

    @Test
    void shouldNotRemoveDirectoryIfNotAdded() {
        TestProxyServer server = mock(TestProxyServer.class);
        ExtensionPtkTest ext = new ExtensionPtkTest(Optional::empty);

        ext.unload();

        verify(server, never()).removeDirectory(any());
    }
}
