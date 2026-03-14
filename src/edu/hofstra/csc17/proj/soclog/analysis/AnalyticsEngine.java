package edu.hofstra.csc17.proj.soclog.analysis;

import edu.hofstra.csc17.proj.soclog.model.event.Event;
import edu.hofstra.csc17.proj.soclog.ioc.IOCMatcher;
import edu.hofstra.csc17.proj.soclog.ioc.index.InvertedIndex;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOC;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOCType;
import edu.hofstra.csc17.proj.soclog.ioc.model.ThreatReport;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

public class AnalyticsEngine {
    private final List<Event> events;

    public AnalyticsEngine(List<Event> events) {
        this.events = new ArrayList<>(Objects.requireNonNull(events));
        this.events.sort(Comparator.comparing(Event::getTimestamp));
    }

    public Set<IOC> extractAllIOCs() {
        Set<IOC> result = new HashSet<>();
        for (Event e : events) {
            result.addAll(IOCMatcher.extractEventFieldsStatic(e));
        }
        return result;
    }

    public Set<IOC> extractIOCs(Instant startInclusive, Instant endInclusive) {
        Set<IOC> result = new HashSet<>();
        for (Event e : events) {
            if (!e.getTimestamp().isBefore(startInclusive) && !e.getTimestamp().isAfter(endInclusive)) {
                result.addAll(IOCMatcher.extractEventFieldsStatic(e));
            }
        }
        return result;
    }

    public List<Event> findEventsWithIOC(IOC target) {
        List<Event> result = new ArrayList<>();
        String normalized = target.getValue().toLowerCase();
        for (Event e : events) {
            for (IOC i : IOCMatcher.extractEventFieldsStatic(e)) {
                if (i.getValue().equalsIgnoreCase(normalized)) {
                    result.add(e);
                    break;
                }
            }
        }
        return result;
    }

    public Map<IOC, Long> findTopIOCs(int limit) {
        Map<IOC, Long> counts = new HashMap<>();
        for (Event e : events) {
            for (IOC i : IOCMatcher.extractEventFieldsStatic(e)) {
                counts.put(i, counts.getOrDefault(i, 0L) + 1);
            }
        }

        return counts.entrySet().stream()
                .sorted(Map.Entry.<IOC, Long>comparingByValue().reversed())
                .limit(limit)
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        Map.Entry::getValue,
                        (a, b) -> a,
                        LinkedHashMap::new));
    }

    public InvertedIndex buildThreatIntelligenceIndex(List<ThreatReport> threatReports) {
        InvertedIndex index = new InvertedIndex();
        for (ThreatReport r : threatReports) index.indexReport(r);
        return index;
    }

    public Map<Event, List<ThreatReport>> findThreatsUsingIndex(InvertedIndex index) {
        Map<Event, List<ThreatReport>> result = new HashMap<>();
        for (Event e : events) {
            List<ThreatReport> matches = new ArrayList<>();
            for (IOC i : IOCMatcher.extractEventFieldsStatic(e)) {
                matches.addAll(index.searchExact(i));
            }
            if (!matches.isEmpty()) result.put(e, matches);
        }
        return result;
    }

    public List<Event> findEventsWithPrefixPattern(InvertedIndex index, String prefix, IOCType type) {
        List<ThreatReport> reports = index.searchPrefix(prefix, type);
        Set<String> values = new HashSet<>();
        for (ThreatReport r : reports) for (IOC i : r.getIOCs()) values.add(i.getValue());

        List<Event> result = new ArrayList<>();
        for (Event e : events) {
            for (IOC i : IOCMatcher.extractEventFieldsStatic(e)) {
                if (values.contains(i.getValue())) {
                    result.add(e);
                    break;
                }
            }
        }
        return result;
    }

    public List<Event> findEventsInSubnet(String subnetPrefix) {
        List<Event> result = new ArrayList<>();
        for (Event e : events) {
            if (e.getNetworkInfo() != null) {
                String ip = e.getNetworkInfo().getSrcIP();
                if (ip != null && ip.startsWith(subnetPrefix)) result.add(e);
            }
        }
        return result;
    }

    public Map<IOC, List<ThreatReport>> bulkIOCLookup(InvertedIndex index, List<IOC> iocs) {
        Objects.requireNonNull(index);
        Objects.requireNonNull(iocs);
        return index.searchBatch(iocs);
    }
}
