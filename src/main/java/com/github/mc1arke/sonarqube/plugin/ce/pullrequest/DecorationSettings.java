/*
 * Copyright (C) 2026 Michael Clarke
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 */
package com.github.mc1arke.sonarqube.plugin.ce.pullrequest;

import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.sonar.api.issue.impact.Severity;
import org.sonar.api.issue.impact.SoftwareQuality;

import com.github.mc1arke.sonarqube.plugin.CommunityBranchPlugin;

/**
 * Project-level options controlling how discussion-based decorators (GitLab, Azure DevOps) annotate a pull request.
 * Read from the scanner context, where {@code ScannerPullRequestPropertySensor} places them.
 */
public record DecorationSettings(long issueDiscussionThreshold,
                                 boolean disableSummary,
                                 boolean deleteSummary,
                                 boolean deleteResolvedDiscussions,
                                 boolean reopenResolvedDiscussions,
                                 boolean disablePipelineStatus,
                                 Set<SoftwareQuality> allowedSoftwareQualities,
                                 Severity minimumImpactSeverity) {

    public DecorationSettings {
        allowedSoftwareQualities = Set.copyOf(allowedSoftwareQualities);
    }

    public static DecorationSettings from(AnalysisDetails analysis) {
        return new DecorationSettings(
                analysis.getScannerProperty(CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD)
                        .map(DecorationSettings::parseThreshold)
                        .orElse(CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD_UNLIMITED),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DISABLE_ANALYSIS_SUMMARY, false),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DELETE_ANALYSIS_SUMMARY, true),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DELETE_RESOLVED_DISCUSSIONS, false),
                booleanProperty(analysis, CommunityBranchPlugin.PR_REOPEN_RESOLVED_DISCUSSIONS, false),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DISABLE_ANALYSIS_PIPELINE_STATUS, false),
                analysis.getScannerProperty(CommunityBranchPlugin.PR_ALLOWED_SOFTWARE_QUALITIES)
                        .map(DecorationSettings::parseSoftwareQualities)
                        .orElse(Set.of()),
                analysis.getScannerProperty(CommunityBranchPlugin.PR_MINIMUM_IMPACT_SEVERITY)
                        .flatMap(value -> parseEnum(Severity.class, value))
                        .orElse(Severity.INFO));
    }

    /**
     * @return whether the given issue passes the software quality and impact severity filters. An issue passes if
     * at least one of its impacts is on an allowed software quality with at least the minimum severity. Issues without
     * impacts only pass if no filter is configured.
     */
    public boolean isCommentable(PostAnalysisIssueVisitor.LightIssue issue) {
        if (allowedSoftwareQualities.isEmpty() && minimumImpactSeverity == Severity.INFO) {
            return true;
        }
        Map<SoftwareQuality, Severity> impacts = issue.impacts();
        if (impacts == null) {
            return false;
        }
        int minimumRank = severityRank(minimumImpactSeverity);
        return impacts.entrySet().stream()
                .anyMatch(impact -> (allowedSoftwareQualities.isEmpty() || allowedSoftwareQualities.contains(impact.getKey()))
                        && severityRank(impact.getValue()) >= minimumRank);
    }

    /**
     * @return the rank of the severity from lowest (0) to highest, or -1 if unknown.
     */
    public static int severityRank(Severity severity) {
        return CommunityBranchPlugin.PR_IMPACT_SEVERITIES_LIST.indexOf(severity);
    }

    private static Set<SoftwareQuality> parseSoftwareQualities(String value) {
        return Arrays.stream(value.split(","))
                .map(quality -> parseEnum(SoftwareQuality.class, quality))
                .flatMap(Optional::stream)
                .collect(Collectors.toUnmodifiableSet());
    }

    private static <E extends Enum<E>> Optional<E> parseEnum(Class<E> type, String value) {
        try {
            return Optional.of(Enum.valueOf(type, value.trim().toUpperCase(Locale.ROOT)));
        } catch (IllegalArgumentException ex) {
            return Optional.empty();
        }
    }

    public boolean isIssueDiscussionsDisabled() {
        return issueDiscussionThreshold == CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD_NONE;
    }

    public boolean isIssueDiscussionsLimited() {
        return issueDiscussionThreshold > 0;
    }

    private static boolean booleanProperty(AnalysisDetails analysis, String key, boolean defaultValue) {
        return analysis.getScannerProperty(key)
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .map(Boolean::parseBoolean)
                .orElse(defaultValue);
    }

    private static long parseThreshold(String value) {
        try {
            long threshold = Long.parseLong(value.trim());
            return threshold < 0 ? CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD_UNLIMITED : threshold;
        } catch (NumberFormatException ex) {
            return CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD_UNLIMITED;
        }
    }
}
