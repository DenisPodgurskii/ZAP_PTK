package org.zaproxy.addon.ptk.ascan;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.AbstractHostPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.client.ExtensionClientIntegration;
import org.zaproxy.addon.client.spider.ClientSpider;
import org.zaproxy.addon.client.spider.ClientSpiderOptions;
import org.zaproxy.addon.client.spider.ScanOptions;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.addon.ptk.ExtensionPtk;
import org.zaproxy.addon.ptk.PtkResourcesLoader;
import org.zaproxy.addon.ptk.model.EngineMapping;
import org.zaproxy.addon.ptk.model.ModuleRuleMapping;
import org.zaproxy.addon.ptk.model.ZapMappingDefinition;
import org.zaproxy.addon.ptk.options.PtkParam;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;

/**
 * Active scan rule that drives the Client Spider so PTK's in-browser engines (SAST/IAST/DAST) run
 * over the target host. The rule itself raises no alerts; PTK reports findings asynchronously
 * through the existing PTK callback flow.
 */
public class PtkActiveScanRule extends AbstractHostPlugin {

    private static final Logger LOGGER = LogManager.getLogger(PtkActiveScanRule.class);

    private static final int PLUGIN_ID = 230000;
    private static final String MESSAGE_PREFIX = "ptk.ascan.";

    private static final long POLL_INTERVAL_MS = 500L;

    /** The PTK engines whose rules are run by this rule, as active scan rules. */
    private static final Set<String> ACTIVE_ENGINES = Set.of("DAST", "IAST");

    private static volatile Map<String, String> alertTags;

    @Override
    public int getId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString(MESSAGE_PREFIX + "name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(MESSAGE_PREFIX + "desc");
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString(MESSAGE_PREFIX + "soln");
    }

    @Override
    public String getReference() {
        return Constant.messages.getString(MESSAGE_PREFIX + "refs");
    }

    @Override
    public int getCategory() {
        return Category.BROWSER;
    }

    @Override
    public int getRisk() {
        return Alert.RISK_INFO;
    }

    @Override
    public int getCweId() {
        return 0;
    }

    @Override
    public int getWascId() {
        return 0;
    }

    @Override
    public Map<String, String> getAlertTags() {
        Map<String, String> tags = alertTags;
        if (tags == null) {
            try {
                tags = getPolicyTags(new PtkResourcesLoader().loadZapMapping());
            } catch (Exception e) {
                LOGGER.warn("Failed to load the PTK policy tags: {}", e.getMessage(), e);
                tags = Map.of();
            }
            alertTags = tags;
        }
        return tags;
    }

    /**
     * Returns the superset of the ZAP policy tags of the PTK active (DAST and IAST) rules. This
     * rule runs all of them, so it has to be in every policy that any of them are in, otherwise
     * those rules would never run.
     *
     * @param mapping the ZAP mapping
     * @return the policy tags, in {@link PolicyTag} order, never {@code null}
     */
    static Map<String, String> getPolicyTags(ZapMappingDefinition mapping) {
        if (mapping == null || mapping.getEngines() == null) {
            return Map.of();
        }
        Set<String> used =
                mapping.getEngines().stream()
                        .filter(em -> em.getEngine() != null)
                        .filter(em -> ACTIVE_ENGINES.contains(em.getEngine().toUpperCase()))
                        .map(EngineMapping::getModuleMappings)
                        .filter(mms -> mms != null)
                        .flatMap(List::stream)
                        .map(ModuleRuleMapping::getTags)
                        .filter(t -> t != null)
                        .flatMap(List::stream)
                        .collect(Collectors.toSet());
        Map<String, String> tags = new LinkedHashMap<>();
        Stream.of(PolicyTag.values())
                .filter(pt -> used.contains(pt.getTag()))
                .forEach(pt -> tags.put(pt.getTag(), ""));
        return Collections.unmodifiableMap(tags);
    }

    @Override
    public void init() {}

    @Override
    public void scan() {
        HostProcess hostProcess = getParent();
        if (hostProcess == null) {
            LOGGER.warn(
                    "PTK active scan rule skipped: {}",
                    Constant.messages.getString(MESSAGE_PREFIX + "fail.missingdependency"));
            return;
        }

        ExtensionClientIntegration extClient = getExtension(ExtensionClientIntegration.class);
        ExtensionPtk extPtk = getExtension(ExtensionPtk.class);
        if (extClient == null || extPtk == null || extPtk.getParam() == null) {
            skipScan(hostProcess, "fail.missingdependency");
            return;
        }
        PtkParam ptkParam = extPtk.getParam();

        if (!ptkParam.isActiveScanRuleEnabled()) {
            skipScan(hostProcess, "fail.skipped");
            return;
        }

        HttpMessage baseMsg = getBaseMsg();
        String baseUrl =
                baseMsg != null
                                && baseMsg.getRequestHeader() != null
                                && baseMsg.getRequestHeader().getURI() != null
                        ? baseMsg.getRequestHeader().getURI().toString()
                        : null;
        String url = extPtk.resolveActiveScanStartUrl(hostProcess, baseUrl);
        if (url == null) {
            LOGGER.warn(
                    "PTK active scan rule skipped: no unique in-scope start URL for this host process");
            skipScan(hostProcess, "fail.badurl");
            return;
        }
        if (hostProcess.getHttpSender() == null) {
            skipScan(hostProcess, "fail.missingdependency");
            return;
        }
        Context context = hostProcess.getContext();
        User user = baseMsg != null ? hostProcess.getHttpSender().getUser(baseMsg) : null;

        if (extClient.getClientParam() == null) {
            skipScan(hostProcess, "fail.missingdependency");
            return;
        }
        ClientSpiderOptions options = extClient.getClientSpiderParam().clone();
        options.setBrowserId(ptkParam.getActiveScanBrowserId());
        options.setThreadCount(ptkParam.getActiveScanThreadCount());

        ScanOptions scanOptions =
                ScanOptions.builder()
                        .setContext(context)
                        .setUser(user)
                        .setSubtreeOnly(false)
                        .setExternalControl(true)
                        .setExistingOnly(true)
                        .setHrefType(HistoryReference.TYPE_SCANNER)
                        .setTmpHrefType(HistoryReference.TYPE_SCANNER_TEMPORARY)
                        .setInitiator(HttpSender.ACTIVE_SCANNER_INITIATOR)
                        .setHttpSender(hostProcess.getHttpSender())
                        .setIncludeExtensions(List.of("ptk-latest", "ptk-latest.xpi"))
                        .build();

        int scanId;
        try {
            scanId = extClient.startScan(url, options, scanOptions);
        } catch (Exception e) {
            skipScan(hostProcess, "fail.spiderstart");
            return;
        }

        ClientSpider spider = extClient.getScan(scanId);
        if (spider == null) {
            skipScan(hostProcess, "fail.spidernull");
            return;
        }
        extPtk.seedActiveScanClientSpiderTasks(url);

        long start = System.currentTimeMillis();
        LOGGER.debug("PTK active scan rule started client spider id={} url={}", scanId, url);

        boolean spiderPaused = false;
        try {
            while (spider.isRunning()) {
                if (isStop()) {
                    LOGGER.debug(
                            "PTK active scan rule stopping client spider id={} (active scan stopped)",
                            scanId);
                    spider.stopScan();
                    break;
                }
                boolean parentPaused = hostProcess.isPaused();
                if (parentPaused && !spiderPaused) {
                    spider.pauseScan();
                    spiderPaused = true;
                } else if (!parentPaused && spiderPaused) {
                    spider.resumeScan();
                    spiderPaused = false;
                }
                try {
                    Thread.sleep(POLL_INTERVAL_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    spider.stopScan();
                    break;
                }
            }
        } finally {
            LOGGER.debug(
                    "PTK active scan rule finished client spider id={} url={} elapsedMs={}",
                    scanId,
                    url,
                    System.currentTimeMillis() - start);
        }
    }

    private void skipScan(HostProcess hostProcess, String messageKey) {
        String message = Constant.messages.getString(MESSAGE_PREFIX + messageKey);
        if (hostProcess != null) {
            hostProcess.pluginSkipped(this, message);
        } else {
            LOGGER.warn("PTK active scan rule skipped: {}", message);
        }
    }

    private static <T extends org.parosproxy.paros.extension.Extension> T getExtension(
            Class<T> clazz) {
        return Control.getSingleton().getExtensionLoader().getExtension(clazz);
    }
}
