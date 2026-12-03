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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import com.github.mc1arke.sonarqube.plugin.CommunityBranchPlugin;

class DecorationSettingsTest {

    private final AnalysisDetails analysisDetails = mock();

    @Test
    void shouldUseDefaultsWhenNoPropertiesSet() {
        when(analysisDetails.getScannerProperty(org.mockito.ArgumentMatchers.any())).thenReturn(Optional.empty());

        assertThat(DecorationSettings.from(analysisDetails))
                .isEqualTo(new DecorationSettings(CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD_UNLIMITED,
                        false, true, false, false, false));
    }

    @Test
    void shouldReadAllProperties() {
        when(analysisDetails.getScannerProperty(org.mockito.ArgumentMatchers.any())).thenReturn(Optional.empty());
        when(analysisDetails.getScannerProperty(CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD)).thenReturn(Optional.of("5"));
        when(analysisDetails.getScannerProperty(CommunityBranchPlugin.PR_DISABLE_ANALYSIS_SUMMARY)).thenReturn(Optional.of("true"));
        when(analysisDetails.getScannerProperty(CommunityBranchPlugin.PR_DELETE_ANALYSIS_SUMMARY)).thenReturn(Optional.of("false"));
        when(analysisDetails.getScannerProperty(CommunityBranchPlugin.PR_DELETE_RESOLVED_DISCUSSIONS)).thenReturn(Optional.of("true"));
        when(analysisDetails.getScannerProperty(CommunityBranchPlugin.PR_REOPEN_RESOLVED_DISCUSSIONS)).thenReturn(Optional.of("true"));
        when(analysisDetails.getScannerProperty(CommunityBranchPlugin.PR_DISABLE_ANALYSIS_PIPELINE_STATUS)).thenReturn(Optional.of("true"));

        DecorationSettings settings = DecorationSettings.from(analysisDetails);

        assertThat(settings).isEqualTo(new DecorationSettings(5, true, false, true, true, true));
        assertThat(settings.isIssueDiscussionsLimited()).isTrue();
        assertThat(settings.isIssueDiscussionsDisabled()).isFalse();
    }

    @ParameterizedTest
    @CsvSource({"0,0", "-1,-1", "-7,-1", "' 3 ',3", "abc,-1", "'',-1"})
    void shouldParseThreshold(String value, long expected) {
        when(analysisDetails.getScannerProperty(org.mockito.ArgumentMatchers.any())).thenReturn(Optional.empty());
        when(analysisDetails.getScannerProperty(CommunityBranchPlugin.PR_ISSUE_DISCUSSION_THRESHOLD)).thenReturn(Optional.of(value));

        assertThat(DecorationSettings.from(analysisDetails).issueDiscussionThreshold()).isEqualTo(expected);
    }
}
