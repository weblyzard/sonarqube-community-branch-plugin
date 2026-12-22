/*
 * Copyright (C) 2021-2026 Michael Clarke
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

import com.github.mc1arke.sonarqube.plugin.ce.pullrequest.report.AnalysisIssueSummary;
import com.github.mc1arke.sonarqube.plugin.ce.pullrequest.report.AnalysisSummary;
import com.github.mc1arke.sonarqube.plugin.ce.pullrequest.report.ReportGenerator;
import org.apache.http.NameValuePair;
import org.apache.http.client.utils.URLEncodedUtils;
import org.sonar.api.issue.impact.Severity;
import org.sonar.api.issue.impact.SoftwareQuality;
import org.sonar.ce.task.projectanalysis.scm.Changeset;
import org.sonar.ce.task.projectanalysis.scm.ScmInfoRepository;
import org.sonar.db.alm.setting.AlmSettingDto;
import org.sonar.db.alm.setting.ProjectAlmSettingDto;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public abstract class DiscussionAwarePullRequestDecorator<C, P, U, D, N> implements PullRequestBuildStatusDecorator {

    private static final String RESOLVED_ISSUE_NEEDING_CLOSED_MESSAGE =
            "This issue no longer exists in SonarQube, but due to other comments being present in this discussion, the discussion is not being closed automatically. " +
                    "Please manually resolve this discussion once the other comments have been reviewed.";
    private static final String RESOLVED_SUMMARY_NEEDING_CLOSED_MESSAGE =
            "This summary note is outdated, but due to other comments being present in this discussion, the discussion is not being removed. " +
                    "Please manually resolve this discussion once the other comments have been reviewed.";

    private static final String VIEW_IN_SONARQUBE_LABEL = "View in SonarQube";
    private static final Pattern NOTE_MARKDOWN_VIEW_LINK_PATTERN = Pattern.compile("^\\[" + VIEW_IN_SONARQUBE_LABEL + "]\\((.*?)\\)$");
    private static final String DECORATOR_SUMMARY_COMMENT = "decorator-summary-comment";

    private final ScmInfoRepository scmInfoRepository;
    private final ReportGenerator reportGenerator;

    protected DiscussionAwarePullRequestDecorator(ScmInfoRepository scmInfoRepository, ReportGenerator reportGenerator) {
        super();
        this.scmInfoRepository = scmInfoRepository;
        this.reportGenerator = reportGenerator;
    }

    @Override
    public DecorationResult decorateQualityGateStatus(AnalysisDetails analysis, AlmSettingDto almSettingDto,
                                                      ProjectAlmSettingDto projectAlmSettingDto) {
        DecorationSettings settings = DecorationSettings.from(analysis);

        C client = createClient(almSettingDto, projectAlmSettingDto);

        P pullRequest = getPullRequest(client, almSettingDto, projectAlmSettingDto, analysis);

        List<ComponentIssueScmPath> uncommentedIssues = List.of();
        if (isInlineCommentsEnabled(projectAlmSettingDto)) {
            U user = getCurrentUser(client);

            // issues excluded by the software quality / severity filters are treated like fixed issues
            List<PostAnalysisIssueVisitor.ComponentIssue> openSonarqubeIssues = analysis.getScmReportableIssues().stream()
                    .filter(issue -> settings.isCommentable(issue.getIssue()))
                    .toList();

            List<DiscussionNoteProjectIssueIdentifier<D, N>> currentProjectSonarqubeComments = findSonarqubeComments(client,
                    pullRequest,
                    user)
                    .stream()
                    .filter(comment -> !projectAlmSettingDto.getMonorepo() || isCommentFromCurrentProject(comment, analysis.getAnalysisProjectKey()))
                    .toList();

            List<String> reopenedCommentKeys = settings.reopenResolvedDiscussions() && canReopenDiscussions()
                    ? reopenResolvedDiscussions(client, pullRequest, analysis, currentProjectSonarqubeComments, openSonarqubeIssues)
                    : List.of();

            List<String> commentKeysForOpenComments = new ArrayList<>(closeOldDiscussionsAndExtractRemainingKeys(client,
                    user,
                    currentProjectSonarqubeComments.stream()
                            .filter(DiscussionNoteProjectIssueIdentifier::open)
                            .toList(),
                    openSonarqubeIssues,
                    pullRequest,
                    settings));
            commentKeysForOpenComments.addAll(reopenedCommentKeys);

            List<String> commitIds = getCommitIdsForPullRequest(client, pullRequest);
            uncommentedIssues = limitIssueDiscussions(findIssuesWithoutComments(openSonarqubeIssues,
                    commentKeysForOpenComments)
                    .stream()
                    .map(DiscussionAwarePullRequestDecorator::loadScmPathsForIssues)
                    .flatMap(Optional::stream)
                    .filter(issue -> isIssueFromCommitInCurrentRequest(issue.componentIssue(), commitIds, scmInfoRepository))
                    .toList(), settings);
        }

        AnalysisSummary analysisSummary = reportGenerator.createAnalysisSummary(analysis);
        submitNewComments(client, pullRequest, analysis, uncommentedIssues, analysisSummary);
        if (!settings.disablePipelineStatus()) {
            submitPipelineStatus(client, pullRequest, analysis, analysisSummary, projectAlmSettingDto);
        }

        DecorationResult.Builder builder = DecorationResult.builder();
        createFrontEndUrl(pullRequest, analysis).ifPresent(builder::withPullRequestUrl);
        return builder.build();
    }

    protected void submitNewComments(C client, P pullRequest, AnalysisDetails analysis,
                                     List<ComponentIssueScmPath> issues,
                                     AnalysisSummary analysisSummary) {
        issues.forEach(issue -> submitCommitNoteForIssue(client, pullRequest, issue.componentIssue(), issue.scmPath(),
                analysis, createAnalysisIssueSummary(issue.componentIssue(), analysis)));
        submitSummaryNoteIfEnabled(client, pullRequest, analysis, analysisSummary);
    }

    protected void submitSummaryNoteIfEnabled(C client, P pullRequest, AnalysisDetails analysis, AnalysisSummary analysisSummary) {
        if (!DecorationSettings.from(analysis).disableSummary()) {
            submitSummaryNote(client, pullRequest, analysis, analysisSummary);
        }
    }

    /**
     * @return whether this decorator can reopen a resolved discussion through {@link #reopenDiscussion(Object, Object, Object)}.
     */
    protected boolean canReopenDiscussions() {
        return false;
    }

    protected void reopenDiscussion(C client, D discussion, P pullRequest) {
        throw new UnsupportedOperationException("Reopening discussions is not supported by this decorator");
    }

    /**
     * Refreshes the content of an existing issue note, for example after its discussion has been reopened.
     * The default implementation leaves the note unchanged.
     */
    protected void updateCommitNoteForIssue(C client, P pullRequest, D discussion, N note,
                                            AnalysisIssueSummary analysisIssueSummary) {
        // not supported by default
    }

    protected AnalysisIssueSummary createAnalysisIssueSummary(PostAnalysisIssueVisitor.ComponentIssue issue, AnalysisDetails analysis) {
        return reportGenerator.createAnalysisIssueSummary(issue, analysis);
    }

    protected abstract boolean isInlineCommentsEnabled(ProjectAlmSettingDto projectAlmSettingDto);

    protected abstract C createClient(AlmSettingDto almSettingDto, ProjectAlmSettingDto projectAlmSettingDto);

    protected abstract Optional<String> createFrontEndUrl(P pullRequest, AnalysisDetails analysisDetails);

    protected abstract P getPullRequest(C client, AlmSettingDto almSettingDto, ProjectAlmSettingDto projectAlmSettingDto, AnalysisDetails analysis);

    protected abstract U getCurrentUser(C client);

    protected abstract List<String> getCommitIdsForPullRequest(C client, P pullRequest);

    protected abstract void submitPipelineStatus(C client, P pullRequest, AnalysisDetails analysis, AnalysisSummary analysisSummary, ProjectAlmSettingDto projectAlmSettingDto);

    protected abstract void submitCommitNoteForIssue(C client, P pullRequest, PostAnalysisIssueVisitor.ComponentIssue issue, String filePath,
                                                     AnalysisDetails analysis, AnalysisIssueSummary analysisIssueSummary);

    protected abstract String getNoteContent(C client, N note);

    protected abstract List<N> getNotesForDiscussion(C client, D discussion);

    protected abstract boolean isClosed(D discussion, List<N> notesInDiscussion);

    protected abstract boolean isUserNote(N note);

    protected abstract void addNoteToDiscussion(C client, D discussion, P pullRequest, String note);

    protected abstract void resolveDiscussion(C client, D discussion, P pullRequest);

    protected abstract void deleteDiscussion(C client, D discussion, P pullRequest, List<N> notesForDiscussion);

    protected abstract void submitSummaryNote(C client, P pullRequest, AnalysisDetails analysis, AnalysisSummary analysisSummary);

    protected abstract List<D> getDiscussions(C client, P pullRequest);

    protected abstract boolean isNoteFromCurrentUser(N note, U user);

    private static List<PostAnalysisIssueVisitor.ComponentIssue> findIssuesWithoutComments(List<PostAnalysisIssueVisitor.ComponentIssue> openSonarqubeIssues,
                                                                                           List<String> openGitlabIssueIdentifiers) {
        return openSonarqubeIssues.stream()
                .filter(issue -> !openGitlabIssueIdentifiers.contains(issue.getIssue().key()))
                .filter(issue -> issue.getIssue().getLine().isPresent())
                .toList();
    }

    private static Optional<ComponentIssueScmPath> loadScmPathsForIssues(PostAnalysisIssueVisitor.ComponentIssue componentIssue) {
        return componentIssue.getScmPath()
                .map(scmPath -> new ComponentIssueScmPath(componentIssue, scmPath));
    }

    private static boolean isIssueFromCommitInCurrentRequest(PostAnalysisIssueVisitor.ComponentIssue componentIssue, List<String> commitIds, ScmInfoRepository scmInfoRepository) {
        return componentIssue.getIssue().getLine()
                .flatMap(line -> scmInfoRepository.getScmInfo(componentIssue.getComponent())
                    .filter(scmInfo -> scmInfo.hasChangesetForLine(line))
                    .map(scmInfo -> scmInfo.getChangesetForLine(line)))
                .map(Changeset::getRevision)
                .filter(commitIds::contains)
                .isPresent();
    }

    private static List<ComponentIssueScmPath> limitIssueDiscussions(List<ComponentIssueScmPath> issues, DecorationSettings settings) {
        if (settings.isIssueDiscussionsDisabled()) {
            return List.of();
        }
        if (!settings.isIssueDiscussionsLimited()) {
            return issues;
        }
        return issues.stream()
                .sorted(Comparator.comparingInt((ComponentIssueScmPath issue) -> highestImpactSeverity(issue.componentIssue())).reversed())
                .limit(settings.issueDiscussionThreshold())
                .toList();
    }

    private static int highestImpactSeverity(PostAnalysisIssueVisitor.ComponentIssue componentIssue) {
        Map<SoftwareQuality, Severity> impacts = componentIssue.getIssue().impacts();
        if (impacts == null) {
            return -1;
        }
        return impacts.values().stream()
                .mapToInt(DecorationSettings::severityRank)
                .max()
                .orElse(-1);
    }

    private List<DiscussionNoteProjectIssueIdentifier<D, N>> findSonarqubeComments(C client, P pullRequest, U currentUser) {
        return getDiscussions(client, pullRequest).stream()
                .map(discussion -> toCommentIdentifier(client, discussion, currentUser))
                .flatMap(Optional::stream)
                .toList();
    }

    private Optional<DiscussionNoteProjectIssueIdentifier<D, N>> toCommentIdentifier(C client, D discussion, U currentUser) {
        List<N> comments = getNotesForDiscussion(client, discussion);
        if (comments.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(comments.getFirst())
                .filter(note -> isNoteFromCurrentUser(note, currentUser))
                .map(note -> new DiscussionNoteProjectIssueIdentifier<>(
                        discussion, note, parseIssueDetails(client, note).orElse(null),
                        !isResolved(client, discussion, comments, currentUser) || isSummaryComment(client, note)));
    }

    /**
     * Reopens resolved discussions whose issue is still open in SonarQube, instead of starting a new discussion for it.
     *
     * @return the keys of the issues whose discussion was reopened
     */
    private List<String> reopenResolvedDiscussions(C client, P pullRequest, AnalysisDetails analysis,
                                                   List<DiscussionNoteProjectIssueIdentifier<D, N>> sonarqubeComments,
                                                   List<PostAnalysisIssueVisitor.ComponentIssue> openIssues) {
        Map<String, PostAnalysisIssueVisitor.ComponentIssue> openIssuesByKey = new HashMap<>();
        openIssues.forEach(issue -> openIssuesByKey.putIfAbsent(issue.getIssue().key(), issue));

        List<String> reopenedKeys = new ArrayList<>();
        for (DiscussionNoteProjectIssueIdentifier<D, N> comment : sonarqubeComments) {
            ProjectIssueIdentifier identifier = comment.projectIssueIdentifier();
            if (comment.open() || identifier == null || reopenedKeys.contains(identifier.issueKey())) {
                continue;
            }
            PostAnalysisIssueVisitor.ComponentIssue issue = openIssuesByKey.get(identifier.issueKey());
            if (issue == null || !isClosed(comment.discussion(), getNotesForDiscussion(client, comment.discussion()))) {
                continue;
            }
            reopenDiscussion(client, comment.discussion(), pullRequest);
            updateCommitNoteForIssue(client, pullRequest, comment.discussion(), comment.note(),
                    createAnalysisIssueSummary(issue, analysis));
            reopenedKeys.add(identifier.issueKey());
        }
        return reopenedKeys;
    }

    private List<String> closeOldDiscussionsAndExtractRemainingKeys(C client, U currentUser,
                                                                    List<DiscussionNoteProjectIssueIdentifier<D, N>> openSonarqubeComments,
                                                                    List<PostAnalysisIssueVisitor.ComponentIssue> openIssues,
                                                                    P pullRequest,
                                                                    DecorationSettings settings) {
        List<String> openIssueKeys = openIssues.stream()
                .map(issue -> issue.getIssue().key())
                .toList();

        List<String> remainingCommentKeys = new ArrayList<>();

        for (DiscussionNoteProjectIssueIdentifier<D, N> openSonarqubeComment : openSonarqubeComments) {
            ProjectIssueIdentifier noteIdentifier = openSonarqubeComment.projectIssueIdentifier();
            if (noteIdentifier == null) {
                continue;
            }
            D discussion = openSonarqubeComment.discussion();

            String issueKey = noteIdentifier.issueKey();
            if (DECORATOR_SUMMARY_COMMENT.equals(issueKey)) {
                deleteOrPlaceFinalCommentOnDiscussion(client, currentUser, discussion, pullRequest, settings.deleteSummary());
            } else if (!openIssueKeys.contains(issueKey)) {
                resolveOrPlaceFinalCommentOnDiscussion(client, currentUser, discussion, pullRequest, settings.deleteResolvedDiscussions());
            } else {
                remainingCommentKeys.add(issueKey);
            }
        }

        return remainingCommentKeys;
    }

    private boolean isResolved(C client, D discussion, List<N> notesInDiscussion, U currentUser) {
        return isClosed(discussion, notesInDiscussion) || notesInDiscussion.stream()
                .filter(message -> isNoteFromCurrentUser(message, currentUser))
                .map(message -> getNoteContent(client, message))
                .anyMatch(content -> RESOLVED_ISSUE_NEEDING_CLOSED_MESSAGE.equals(content) || RESOLVED_SUMMARY_NEEDING_CLOSED_MESSAGE.equals(content));
    }

    private boolean isSummaryComment(C client, N note) {
        return parseIssueDetails(client, note)
                .map(identifier -> DECORATOR_SUMMARY_COMMENT.equals(identifier.issueKey()))
                .orElse(false);
    }

    private void resolveOrPlaceFinalCommentOnDiscussion(C client, U currentUser, D discussion, P pullRequest,
                                                        boolean deleteResolvedDiscussion) {
        List<N> notesForDiscussion = getNotesForDiscussion(client, discussion);
        if (notesForDiscussion.stream()
                .filter(this::isUserNote)
                .anyMatch(note -> !isNoteFromCurrentUser(note, currentUser))) {
            addNoteToDiscussion(client, discussion, pullRequest, RESOLVED_ISSUE_NEEDING_CLOSED_MESSAGE);
        } else if (deleteResolvedDiscussion) {
            deleteDiscussion(client, discussion, pullRequest, notesForDiscussion.stream()
                    .filter(note -> isNoteFromCurrentUser(note, currentUser))
                    .toList());
        } else {
            resolveDiscussion(client, discussion, pullRequest);
        }

    }

    private void deleteOrPlaceFinalCommentOnDiscussion(C client, U currentUser, D discussion, P pullRequest,
                                                       boolean deleteSummary) {
        List<N> notesForDiscussion = getNotesForDiscussion(client, discussion);
        boolean outdatedMessageAlreadyPresent = notesForDiscussion.stream()
                .filter(this::isUserNote)
                .filter(note -> isNoteFromCurrentUser(note, currentUser))
                .map(note -> getNoteContent(client, note))
                .anyMatch(RESOLVED_SUMMARY_NEEDING_CLOSED_MESSAGE::equals);

        if (outdatedMessageAlreadyPresent) {
            return;
        }

        if (notesForDiscussion.stream()
            .filter(this::isUserNote)
            .anyMatch(note -> !isNoteFromCurrentUser(note, currentUser))) {
            addNoteToDiscussion(client, discussion, pullRequest, RESOLVED_SUMMARY_NEEDING_CLOSED_MESSAGE);
        } else if (deleteSummary) {
            deleteDiscussion(client, discussion, pullRequest, notesForDiscussion);
        } else if (!isClosed(discussion, notesForDiscussion)) {
            resolveDiscussion(client, discussion, pullRequest);
        }

    }

    protected Optional<ProjectIssueIdentifier> parseIssueDetails(C client, N note) {
        return parseIssueDetails(client, note, VIEW_IN_SONARQUBE_LABEL, NOTE_MARKDOWN_VIEW_LINK_PATTERN);
    }

    protected Optional<ProjectIssueIdentifier> parseIssueDetails(C client, N note, String label, Pattern pattern) {
        String noteContent = getNoteContent(client, note);
        if (noteContent == null) {
            return Optional.empty();
        }
        try (BufferedReader reader = new BufferedReader(new StringReader(noteContent))) {
            return reader.lines()
                    .filter(line -> line.contains(label))
                    .map(line -> parseIssueLineDetails(line, pattern))
                    .flatMap(Optional::stream)
                    .findFirst();
        } catch (IOException ex) {
            throw new IllegalStateException("Could not parse details from note", ex);
        }
    }

    private static Optional<ProjectIssueIdentifier> parseIssueLineDetails(String noteLine, Pattern pattern) {
        Matcher identifierMatcher = pattern.matcher(noteLine);

        if (identifierMatcher.matches()) {
            return parseIssueIdFromUrl(identifierMatcher.group(1));
        } else {
            return Optional.empty();
        }
    }

    private static Optional<ProjectIssueIdentifier> parseIssueIdFromUrl(String issueUrl) {
        URI url = URI.create(issueUrl);
        List<NameValuePair> parameters = URLEncodedUtils.parse(url, StandardCharsets.UTF_8);
        Optional<String> optionalProjectId = parameters.stream()
                .filter(parameter -> "id".equals(parameter.getName()))
                .map(NameValuePair::getValue)
                .findFirst();

        if (optionalProjectId.isEmpty()) {
            return Optional.empty();
        }

        String projectId = optionalProjectId.get();

        if (url.getPath().endsWith("/dashboard")) {
            return Optional.of(new ProjectIssueIdentifier(projectId, DECORATOR_SUMMARY_COMMENT));
        } else if (url.getPath().endsWith("security_hotspots")) {
            return parameters.stream()
                    .filter(parameter -> "hotspots".equals(parameter.getName()))
                    .map(NameValuePair::getValue)
                    .findFirst()
                    .map(issueId -> new ProjectIssueIdentifier(projectId, issueId));
        } else {
            return parameters.stream()
                    .filter(parameter -> "issues".equals(parameter.getName()))
                    .map(NameValuePair::getValue)
                    .findFirst()
                    .map(issueId -> new ProjectIssueIdentifier(projectId, issueId));
        }
    }

    private static boolean isCommentFromCurrentProject(DiscussionNoteProjectIssueIdentifier<?, ?> comment, String projectId) {
        ProjectIssueIdentifier projectIssueIdentifier = comment.projectIssueIdentifier();
        return projectIssueIdentifier != null && projectId.equals(projectIssueIdentifier.projectKey());
    }

    protected record ProjectIssueIdentifier(String projectKey, String issueKey) {

    }


    protected record ComponentIssueScmPath(PostAnalysisIssueVisitor.ComponentIssue componentIssue, String scmPath) {

    }

    private record DiscussionNoteProjectIssueIdentifier<D, N>(D discussion, N note, ProjectIssueIdentifier projectIssueIdentifier,
                                                              boolean open) {

    }
}
