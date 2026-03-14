package test_soclog.analysis;

import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import edu.hofstra.csc17.proj.soclog.analysis.AnalyticsEngine;
import edu.hofstra.csc17.proj.soclog.ioc.index.InvertedIndex;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOC;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOCType;
import edu.hofstra.csc17.proj.soclog.ioc.model.ThreatReport;
import edu.hofstra.csc17.proj.soclog.model.entity.FileInfo;
import edu.hofstra.csc17.proj.soclog.model.entity.NetworkInfo;
import edu.hofstra.csc17.proj.soclog.model.entity.ProcessInfo;
import edu.hofstra.csc17.proj.soclog.model.event.Event;
import edu.hofstra.csc17.proj.soclog.model.event.ExecuteEvent;
import edu.hofstra.csc17.proj.soclog.model.event.OpenEvent;
import edu.hofstra.csc17.proj.soclog.model.event.SendToEvent;
import edu.hofstra.csc17.proj.soclog.model.event.ReceiveFromEvent;

public class AnalyticsEngineTest {

    private AnalyticsEngine analyticsEngine;
    private List<Event> sampleEvents;

    // Test data
    private Instant baseTime;
    private ProcessInfo normalProcess;
    private ProcessInfo maliciousProcess;
    private NetworkInfo normalNetwork;
    private NetworkInfo maliciousNetwork;
    private FileInfo normalFile;
    private FileInfo maliciousFile;

    // Test events
    private Event networkEvent1;
    private Event networkEvent2;
    private Event fileEvent1;
    private Event processEvent1;

    // Threat intelligence data
    private IOC maliciousIP;
    private IOC maliciousDomain;
    private IOC maliciousProcessName;
    private ThreatReport threatReport1;
    private ThreatReport threatReport2;

    @Before
    public void setUp() {
        // Initialize base timestamp
        baseTime = Instant.parse("2024-01-15T10:00:00Z");

        // Create test entities
        normalProcess = new ProcessInfo("chrome", 1234, "/usr/bin/chrome", "user");
        maliciousProcess = new ProcessInfo("malware.exe", 6666, "/tmp/malware.exe", "root");

        normalNetwork = new NetworkInfo("8.8.8.8", 53, "UDP");
        maliciousNetwork = new NetworkInfo("192.168.1.100", 443, "TCP");

        normalFile = new FileInfo("/etc/passwd", 5, "644");
        maliciousFile = new FileInfo("/tmp/backdoor.sh", 10, "755");

        // Create test events with different timestamps
        networkEvent1 = new SendToEvent(
            baseTime,
            normalProcess,
            maliciousNetwork,
            "0"
        );

        networkEvent2 = new ReceiveFromEvent(
            baseTime.plusSeconds(60),
            normalProcess,
            normalNetwork,
            "0"
        );

        fileEvent1 = new OpenEvent(
            baseTime.plusSeconds(120),
            normalProcess,
            maliciousFile,
            "0"
        );

        processEvent1 = new ExecuteEvent(
            baseTime.plusSeconds(180),
            maliciousProcess,
            normalFile,
            "0"
        );

        // Create sample event list
        sampleEvents = Arrays.asList(networkEvent1, networkEvent2, fileEvent1, processEvent1);
        analyticsEngine = new AnalyticsEngine(sampleEvents);

        // Initialize threat intelligence data
        maliciousIP = new IOC("192.168.1.100", IOCType.IP_ADDRESS);
        maliciousDomain = new IOC("evil.com", IOCType.DOMAIN);
        maliciousProcessName = new IOC("malware.exe", IOCType.PROCESS_NAME);

        threatReport1 = new ThreatReport(
            "RPT-001",
            Instant.parse("2024-01-10T00:00:00Z"),
            Arrays.asList(maliciousIP, maliciousDomain),
            "APT28",
            "HIGH",
            "Credential harvesting campaign"
        );

        threatReport2 = new ThreatReport(
            "RPT-002",
            Instant.parse("2024-01-12T00:00:00Z"),
            Arrays.asList(maliciousProcessName),
            "Lazarus",
            "CRITICAL",
            "Ransomware deployment"
        );
    }

    @Test
    public void testExtractAllIOCs() {
        Set<IOC> iocs = analyticsEngine.extractAllIOCs();
        assertNotNull("IOC set should not be null", iocs);
        assertFalse("Should extract IOCs from events", iocs.isEmpty());
    }

    @Test
    public void testExtractIOCs_TimeWindow() {
        Instant start = baseTime;
        Instant end = baseTime.plusSeconds(90);

        Set<IOC> iocs = analyticsEngine.extractIOCs(start, end);
        assertNotNull("IOC set should not be null", iocs);
        // Should only include IOCs from events within the time window
    }

    @Test
    public void testBuildThreatIntelligenceIndex() {
        List<ThreatReport> reports = Arrays.asList(threatReport1, threatReport2);
        InvertedIndex index = analyticsEngine.buildThreatIntelligenceIndex(reports);

        assertNotNull("Index should not be null", index);
        assertEquals("Should index 2 reports", 2, index.getReportCount());
    }

    @Test
    public void testFindEventsInSubnet() {
        String subnet = "192.168.1.";
        List<Event> subnetEvents = analyticsEngine.findEventsInSubnet(subnet);

        assertNotNull("Result should not be null", subnetEvents);
        // Should find networkEvent1 which communicates with 192.168.1.100
    }

    // TODO: Add more tests for other AnalyticsEngine methods
}
