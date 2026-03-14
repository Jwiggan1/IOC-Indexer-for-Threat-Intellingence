package edu.hofstra.csc17.proj.soclog.ioc.index;

import edu.hofstra.csc17.proj.soclog.ioc.model.IOC;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOCType;
import edu.hofstra.csc17.proj.soclog.ioc.model.ThreatReport;

import java.util.*;

public class InvertedIndex {

    private final Map<String, List<ThreatReport>> exactIndex;
    private final TreeMap<String, List<ThreatReport>> domainPrefixIndex;
    private final TreeMap<String, List<ThreatReport>> domainSuffixIndex;
    private final TreeMap<String, List<ThreatReport>> ipPrefixIndex;
    private final Map<String, ThreatReport> reportById;

    public InvertedIndex() {
        this.exactIndex = new HashMap<>();
        this.domainPrefixIndex = new TreeMap<>();
        this.domainSuffixIndex = new TreeMap<>();
        this.ipPrefixIndex = new TreeMap<>();
        this.reportById = new HashMap<>();
    }

    public void indexReport(ThreatReport report) {
        if (report == null) throw new IllegalArgumentException("Report cannot be null");
        if (reportById.containsKey(report.getId())) throw new IllegalArgumentException("Report already indexed");

        reportById.put(report.getId(), report);

        for (IOC ioc : report.getIOCs()) {
            String value = ioc.getValue();

            // Exact index
            exactIndex.computeIfAbsent(value, k -> new ArrayList<>()).add(report);

            // Domain or IP prefix indexes
            if (ioc.getType() == IOCType.DOMAIN) {
                domainPrefixIndex.computeIfAbsent(value, k -> new ArrayList<>()).add(report);
                String reversed = new StringBuilder(value).reverse().toString();
                domainSuffixIndex.computeIfAbsent(reversed, k -> new ArrayList<>()).add(report);
            } else if (ioc.getType() == IOCType.IP_ADDRESS) {
                ipPrefixIndex.computeIfAbsent(value, k -> new ArrayList<>()).add(report);
            }
        }
    }

    public List<ThreatReport> searchExact(IOC ioc) {
        if (ioc == null) return Collections.emptyList();
        return exactIndex.getOrDefault(ioc.getValue(), Collections.emptyList());
    }

    public List<ThreatReport> searchPrefix(String prefix, IOCType type) {
        if (type != IOCType.DOMAIN && type != IOCType.IP_ADDRESS)
            throw new IllegalArgumentException("Prefix search only allowed for DOMAIN and IP_ADDRESS");

        if (type == IOCType.IP_ADDRESS) return collectPrefix(ipPrefixIndex, prefix);

        if (!prefix.startsWith("*.")) return collectPrefix(domainPrefixIndex, prefix);

        // Suffix case "*.evil.com"
        String reversed = new StringBuilder(prefix.substring(2)).reverse().toString();
        return collectPrefix(domainSuffixIndex, reversed);
    }

    private List<ThreatReport> collectPrefix(TreeMap<String, List<ThreatReport>> map, String prefix) {
        String end = prefix + Character.MAX_VALUE;
        return map.subMap(prefix, true, end, true).values().stream()
                  .collect(ArrayList::new, List::addAll, List::addAll);
    }

    public Map<IOC, List<ThreatReport>> searchBatch(List<IOC> iocs) {
        Objects.requireNonNull(iocs);
        Map<IOC, List<ThreatReport>> results = new HashMap<>();
        for (IOC ioc : iocs) {
            results.put(ioc, searchExact(ioc));
        }
        return results;
    }

    public boolean removeReport(String reportId) {
        ThreatReport report = reportById.remove(reportId);
        if (report == null) return false;

        for (IOC ioc : report.getIOCs()) {
            String value = ioc.getValue();

            // Exact
            List<ThreatReport> exactList = exactIndex.get(value);
            if (exactList != null) {
                exactList.remove(report);
                if (exactList.isEmpty()) exactIndex.remove(value);
            }

            // Domain
            if (ioc.getType() == IOCType.DOMAIN) {
                List<ThreatReport> prefixList = domainPrefixIndex.get(value);
                if (prefixList != null) {
                    prefixList.remove(report);
                    if (prefixList.isEmpty()) domainPrefixIndex.remove(value);
                }
                String reversed = new StringBuilder(value).reverse().toString();
                List<ThreatReport> suffixList = domainSuffixIndex.get(reversed);
                if (suffixList != null) {
                    suffixList.remove(report);
                    if (suffixList.isEmpty()) domainSuffixIndex.remove(reversed);
                }
            }

            // IP
            else if (ioc.getType() == IOCType.IP_ADDRESS) {
                List<ThreatReport> ipList = ipPrefixIndex.get(value);
                if (ipList != null) {
                    ipList.remove(report);
                    if (ipList.isEmpty()) ipPrefixIndex.remove(value);
                }
            }
        }
        return true;
    }

    public int getReportCount() {
        return reportById.size();
    }

    public int getUniqueIOCCount() {
        return exactIndex.size();
    }
}
