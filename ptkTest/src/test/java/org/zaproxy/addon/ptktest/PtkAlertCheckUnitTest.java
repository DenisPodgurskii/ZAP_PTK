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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;

class PtkAlertCheckUnitTest {

    private static Alert alert(int pluginId) {
        return Alert.builder().setPluginId(pluginId).build();
    }

    @Test
    void shouldReportAlertsFound() {
        List<Alert> alerts = List.of(alert(220001), alert(210000), alert(210000), alert(10020));

        String report = PtkAlertCheck.check(alerts, 220001, 210000);

        assertEquals("PTK alerts found: 220001 (1) 210000 (2)", report);
    }

    @Test
    void shouldThrowIfAlertsMissing() {
        List<Alert> alerts = List.of(alert(220001), alert(10020));

        IllegalStateException e =
                assertThrows(
                        IllegalStateException.class,
                        () -> PtkAlertCheck.check(alerts, 220001, 210000, 200007));

        assertEquals(
                "No alerts for the PTK scan rules [210000, 200007], the session has alerts for the"
                        + " scan rules [10020, 220001]",
                e.getMessage());
    }

    @Test
    void shouldThrowIfNoIds() {
        assertThrows(IllegalArgumentException.class, () -> PtkAlertCheck.check(List.of()));
    }
}
