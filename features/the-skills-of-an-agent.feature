Feature: the graph knows which skills an agent has and whether anybody reviewed them

  A skill is a folder an agent reads and runs. `tokenfuse skill-scan` says what each
  one is and what became of its pin. idryx reads those reports, and a report that
  leaves something open never reads as "all pinned".

  Scenario: a skill nobody pinned is a finding, and a pinned one is not
    Given an agent whose report lists a pinned skill and an unpinned one
    When detection runs
    Then the unpinned skill is named in a finding and the pinned one is not
  # @test:TestAnAgentWithAnUnpinnedSkillGetsAFindingAndAPinnedOneDoesNot

  Scenario: a skill changed after its review
    Given an agent with a skill whose bytes are not the pinned ones
    When detection runs
    Then the finding is high, and critical when the agent is privileged
  # @test:TestAChangedSkillOnAPrivilegedAgentIsCritical

  Scenario: a report that names no agent
    Given a report with no agent in it
    When it is loaded
    Then it is counted on stderr and its skills are attached to nobody
  # @test:TestAReportNamingNoAgentIsCountedAndAttachedToNobody

  Scenario: a report that cannot be used
    Given a report in a newer format, or one that is no report
    When it is loaded
    Then stderr says so, with the text of the report escaped, and the plane is not read
  # @test:TestAReportThatLeavesSomethingOpenIsSaidAndIsNotAReadPlane

  Scenario: no report at all
    Given an agent with no finding and no report of its skills
    When its level is computed
    Then the skills plane is not read and the agent is unknown, not baseline
  # @test:TestWithoutASkillsReportThePlaneIsNotReadAndTheAgentIsNotBaseline

  Scenario: an operator who runs no scan
    Given a deployment with no report of skills
    When the operator names the other five planes
    Then every level is the one those five planes give
  # @test:TestAnOperatorWithNoScanDeclaresTheOtherPlanesAndKeepsTheLevels

  Scenario: the BOM has the digest and never the body
    Given a report of an agent's skills
    When its BOM is written
    Then each skill is a component with its SHA-256 digest, and nothing in the skill is there
  # @test:TestBOMCarriesTheSkillDigestAndNeverItsBody

  Scenario: a report does not vouch for the agent it names
    Given a process that claims to be an agent nothing declares, and a skills report with that name
    When detection runs
    Then the claim is still a finding, and it is none once an inventory names the agent
  # @test:TestASkillsReportDoesNotVouchForTheAgentItNames

  Scenario: a scan that did not look at everything
    Given one agent whose scan was cut short and others with whole ones
    When the levels are computed
    Then that agent is not observed and the levels of the others stay
  # @test:TestAnUnfinishedScanLeavesItsOwnAgentOpenAndNoOther

  Scenario: an older report after a newer one
    Given a database that holds a changed skill, and an older report that says it was pinned
    When the older report is loaded
    Then it is refused and counted, and the finding stays
  # @test:TestAnOlderSkillsReportIsRefusedAndTheFindingStays
