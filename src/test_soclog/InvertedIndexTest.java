package test_soclog;

import edu.hofstra.csc17.proj.soclog.ioc.index.InvertedIndex;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOC;
import edu.hofstra.csc17.proj.soclog.ioc.model.IOCType;
import edu.hofstra.csc17.proj.soclog.ioc.model.ThreatReport;
import org.junit.Before;
import org.junit.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;

public class InvertedIndexTest {

    private InvertedIndex index;
    private IOC domainIOC;
    private IOC ipIOC;
    private IOC hashIOC;
    private ThreatReport report1;
    private ThreatReport report2;

    @Before
    public void setUp() {
        index = new InvertedIndex();

        domainIOC = new IOC("evil.com", IOCType.DOMAIN);
        ipIOC = new IOC("192.168.1.100", IOCType.IP_ADDRESS);
        hashIOC = new IOC("abc123", IOCType.FILE_HASH);

        report1 = new ThreatReport(
            "RPT001",
            Instant.parse("2024-01-15T10:00:00Z"),
            Arrays.asList(domainIOC, ipIOC),
            "APT28",
            "HIGH",
            "Test report 1"
        );

        report2 = new ThreatReport(
            "RPT002",
            Instant.parse("2024-01-16T10:00:00Z"),
            Arrays.asList(domainIOC, hashIOC),
            "Unknown",
            "MEDIUM",
            "Test report 2"
        );
    }

    @Test
    public void testSearchExact_Found() {
        index.indexReport(report1);
        index.indexReport(report2);

        List<ThreatReport> results = index.searchExact(domainIOC);
        assertEquals(2, results.size());
        assertTrue(results.contains(report1));
        assertTrue(results.contains(report2));
    }

    @Test
    public void testSearchExact_NotFound() {
        index.indexReport(report1);

        IOC unknownIOC = new IOC("unknown.com", IOCType.DOMAIN);
        List<ThreatReport> results = index.searchExact(unknownIOC);
        assertTrue(results.isEmpty());
    }

}
