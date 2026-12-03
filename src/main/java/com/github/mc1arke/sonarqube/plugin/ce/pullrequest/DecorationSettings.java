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
                                 boolean disablePipelineStatus) {

    public static DecorationSettings from(AnalysisDetails analysis) {
        return new DecorationSettings(
                analysis.getScannerProperty(CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD)
                        .map(DecorationSettings::parseThreshold)
                        .orElse(CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD_UNLIMITED),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DISABLE_ANALYSIS_SUMMARY, false),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DELETE_ANALYSIS_SUMMARY, true),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DELETE_RESOLVED_DISCUSSIONS, false),
                booleanProperty(analysis, CommunityBranchPlugin.PR_REOPEN_RESOLVED_DISCUSSIONS, false),
                booleanProperty(analysis, CommunityBranchPlugin.PR_DISABLE_ANALYSIS_PIPELINE_STATUS, false));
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
