package edu.hofstra.csc17.proj.soclog.ioc;

import edu.hofstra.csc17.proj.soclog.ioc.model.IOC;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOCType;
import edu.hofstra.csc17.proj.soclog.model.entity.FileInfo;
import edu.hofstra.csc17.proj.soclog.model.entity.NetworkInfo;
import edu.hofstra.csc17.proj.soclog.model.entity.ProcessInfo;
import edu.hofstra.csc17.proj.soclog.model.event.Event;

import java.util.*;

/**
 * Comprehensive IOC detection and extraction engine.
 * Matches events against known IOCs from threat intelligence reports.
 */
public class IOCMatcher {

    private final Map<IOCType, Set<String>> index;

    /**
     * Constructor: Builds hash sets for fast IOC lookup.
     * Time Complexity: O(n) for n known IOCs
     * Space Complexity: O(n)
     */
    public IOCMatcher(List<IOC> knownIOCs) {
        this.index = new HashMap<>();
        for (IOCType type : IOCType.values()) {
            index.put(type, new HashSet<>());
        }

        for (IOC ioc : knownIOCs) {
            String normalized = normalize(ioc.getValue());
            index.get(ioc.getType()).add(normalized);
        }
    }

    /**
     * Matches a single event against known IOCs.
     * Time Complexity: O(k) where k = #fields extracted from event
     * Space Complexity: O(m) where m = #matched IOCs
     */
    public List<IOC> matchEvent(Event event) {
        List<IOC> matches = new ArrayList<>();
        List<ExtractedField> fields = extractEventFields(event);

        for (ExtractedField field : fields) {
            Set<String> iocSet = index.get(field.type);
            if (iocSet != null && iocSet.contains(field.valueNormalized)) {
                matches.add(new IOC(field.type, field.valueOriginal));
            }
        }

        return matches;
    }

    public Map<Event, List<IOC>> matchEvents(List<Event> events) {
        Map<Event, List<IOC>> results = new HashMap<>();
        for (Event event : events) {
            List<IOC> matches = matchEvent(event);
            if (!matches.isEmpty()) {
                results.put(event, matches);
            }
        }
        return results;
    }

    public List<Event> findThreats(List<Event> events) {
        List<Event> threats = new ArrayList<>();
        for (Event event : events) {
            if (!matchEvent(event).isEmpty()) {
                threats.add(event);
            }
        }
        return threats;
    }

    // ===================== HELPERS =====================

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase();
    }

    private List<ExtractedField> extractEventFields(Event event) {
        List<ExtractedField> fields = new ArrayList<>();

        if (event.getFileInfo() != null) {
            FileInfo f = event.getFileInfo();
            if (f.getFilename() != null) fields.add(new ExtractedField(IOCType.FILE_NAME, f.getFilename()));
            if (f.getHash() != null) fields.add(new ExtractedField(IOCType.FILE_HASH, f.getHash()));
        }

        if (event.getNetworkInfo() != null) {
            NetworkInfo n = event.getNetworkInfo();
            if (n.getSrcIP() != null) fields.add(new ExtractedField(IOCType.IP_ADDRESS, n.getSrcIP()));
            if (n.getDstIP() != null) fields.add(new ExtractedField(IOCType.IP_ADDRESS, n.getDstIP()));
            if (n.getDomain() != null) fields.add(new ExtractedField(IOCType.DOMAIN, n.getDomain()));
        }

        if (event.getProcessInfo() != null) {
            ProcessInfo p = event.getProcessInfo();
            if (p.getProcessName() != null) fields.add(new ExtractedField(IOCType.PROCESS_NAME, p.getProcessName()));
            if (p.getCommandLine() != null) fields.add(new ExtractedField(IOCType.COMMAND, p.getCommandLine()));
        }

        return fields;
    }

    // Inner helper class to normalize extracted fields
    private class ExtractedField {
        final IOCType type;
        final String valueOriginal;
        final String valueNormalized;

        ExtractedField(IOCType type, String value) {
            this.type = type;
            this.valueOriginal = value;
            this.valueNormalized = normalize(value);
        }
    }

    // Optional: static version for AnalyticsEngine usage
    public static List<IOC> extractEventFieldsStatic(Event event) {
        IOCMatcher temp = new IOCMatcher(Collections.emptyList());
        List<IOC> iocs = new ArrayList<>();
        for (ExtractedField f : temp.extractEventFields(event)) {
            iocs.add(new IOC(f.type, f.valueOriginal));
        }
        return iocs;
    }
}
