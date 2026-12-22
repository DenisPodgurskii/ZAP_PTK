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

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/**
 * Checks that the session has alerts raised by the given PTK rules, for use from integration test
 * plans, for example from a standalone script:
 *
 * <pre>{@code
 * var PtkAlertCheck = Java.type("org.zaproxy.addon.ptktest.PtkAlertCheck");
 * print(PtkAlertCheck.check(210000, 200007));
 * }</pre>
 *
 * <p>This is needed for the alerts raised in the active scan: the Automation Framework alert tests
 * of the activeScan job only consider the alerts raised by the scan itself, not the ones PTK
 * raises.
 */
public final class PtkAlertCheck {

    private PtkAlertCheck() {}

    /**
     * Checks that the session has at least one alert for each of the given scan rule IDs.
     *
     * @param pluginIds the scan rule (plugin) IDs of the expected alerts.
     * @return a report of the alerts found.
     * @throws IllegalStateException if the alerts are not available or any of the IDs has no
     *     alerts.
     */
    public static String check(int... pluginIds) {
        ExtensionAlert extAlert =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
        if (extAlert == null) {
            throw new IllegalStateException("The alerts extension is not available.");
        }
        return check(extAlert.getAllAlerts(), pluginIds);
    }

    static String check(Collection<Alert> alerts, int... pluginIds) {
        if (pluginIds == null || pluginIds.length == 0) {
            throw new IllegalArgumentException("No scan rule IDs to check.");
        }
        Set<Integer> found =
                alerts.stream()
                        .map(Alert::getPluginId)
                        .collect(Collectors.toCollection(TreeSet::new));
        List<Integer> missing =
                Arrays.stream(pluginIds).filter(id -> !found.contains(id)).boxed().toList();
        if (!missing.isEmpty()) {
            throw new IllegalStateException(
                    "No alerts for the PTK scan rules "
                            + missing
                            + ", the session has alerts for the scan rules "
                            + found);
        }
        StringBuilder sb = new StringBuilder("PTK alerts found:");
        for (int id : pluginIds) {
            long count = alerts.stream().filter(a -> a.getPluginId() == id).count();
            sb.append(' ').append(id).append(" (").append(count).append(')');
        }
        return sb.toString();
    }
}
