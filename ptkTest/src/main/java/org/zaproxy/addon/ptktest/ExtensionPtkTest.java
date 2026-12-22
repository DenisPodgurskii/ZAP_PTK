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

import java.util.Optional;
import java.util.function.Supplier;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.zaproxy.addon.dev.ExtensionDev;
import org.zaproxy.addon.dev.TestDirectory;
import org.zaproxy.addon.dev.TestProxyServer;

/**
 * Plugs the PTK test app into the test server of the dev add-on, under {@code /ptk/}. The server
 * only exists when ZAP is run in dev mode, otherwise this extension does nothing.
 *
 * <p>The files are served from {@code <ZAP home>/addOnData/dev/server/ptk/}, installed through the
 * {@code zapHomeFiles} of this add-on.
 */
public class ExtensionPtkTest extends ExtensionAdaptor {

    public static final String NAME = "ExtensionPtkTest";

    static final String PTK_DIR_NAME = "ptk";

    private final Supplier<Optional<TestProxyServer>> serverSupplier;
    private TestProxyServer server;

    public ExtensionPtkTest() {
        this(ExtensionPtkTest::getDevServer);
    }

    ExtensionPtkTest(Supplier<Optional<TestProxyServer>> serverSupplier) {
        super(NAME);
        this.serverSupplier = serverSupplier;
    }

    private static Optional<TestProxyServer> getDevServer() {
        return Optional.ofNullable(
                        Control.getSingleton()
                                .getExtensionLoader()
                                .getExtension(ExtensionDev.class))
                .flatMap(ExtensionDev::getTestServer);
    }

    @Override
    public String getUIName() {
        return "OWASP PTK Test";
    }

    @Override
    public String getDescription() {
        return "Test app for the OWASP PTK integration tests.";
    }

    // The dev add-on creates its server when it is hooked, which can be after this extension is
    // hooked, so plug in once all of the extensions have been initialised.
    @Override
    public synchronized void postInit() {
        if (server == null) {
            serverSupplier
                    .get()
                    .ifPresent(
                            s -> {
                                s.addDirectory("", new TestDirectory(s, PTK_DIR_NAME));
                                server = s;
                            });
        }
    }

    @Override
    public synchronized void unload() {
        if (server != null) {
            server.removeDirectory(PTK_DIR_NAME);
            server = null;
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }
}
