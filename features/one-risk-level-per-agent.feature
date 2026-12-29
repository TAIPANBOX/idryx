Feature: every agent has one risk level, and it says what it stands on

  An operator asks which agent to look at first. idryx answers with one of five
  levels for each agent, critical, high, elevated, unknown or baseline, with the
  findings behind it and what could not be read. No data is unknown.

  Scenario: the level is the worst finding
    Given an agent with findings of several severities
    When its level is computed
    Then it is critical, high or elevated by the worst of them, and low and info findings are notes
  # @test:TestTheLevelIsTheHighestFinding

  Scenario: something the agent did and something else, both high, is critical
    Given a high behaviour finding and a high finding of another class
    When the level is computed
    Then it is critical and names both, and posture alone stays high
  # @test:TestBehaviourPlusAnotherClassAtHighIsCriticalAndPostureAloneIsNot

  Scenario: an agent nothing observed is unknown
    Given an agent and no source that was read
    When its level is computed
    Then it is unknown, never baseline, and every plane is listed as not read
  # @test:TestAnAgentNoPlaneObservedIsUnknownNeverBaseline

  Scenario: a source that is empty, stale, short or silent on the agent leaves no baseline
    Given a source with no record, an old one, one that refused records or one that lists others only
    When the level of an agent with no finding is computed
    Then it is unknown and the gap is named
  # @test:TestAPlaneLessThanReadIsUnknownNeverBaseline

  Scenario: a level with a gap under it is a lower bound
    Given a high finding and a plane that was not read
    When the level is computed
    Then it stays high and says at least
  # @test:TestAGapMakesAHigherLevelALowerBound

  Scenario: a finding of a window stops counting when the window ends
    Given a finding that says when it ends
    When the level is computed after that
    Then the finding is not a reason
  # @test:TestAReasonEndsWhenItsWindowDoes

  Scenario: a plane the operator does not run is declared out and printed
    Given --planes that leaves egress and mcp out
    When idryx risk runs
    Then they are printed as declared out and make no agent unknown
  # @test:TestADeclaredOutPlaneIsPrintedAndDoesNotMakeUnknown

  Scenario: a claim of an agent's name moves no level
    Given a finding about a claimed subject
    When levels are computed
    Then the claim has no level, and the finding is shown beside the agent it names
  # @test:TestAClaimedSubjectHasNoLevelAndMovesNone

  Scenario: the same graph gives the same bytes
    Given one estate loaded in two hundred orders
    When idryx risk runs on each
    Then the output is the same byte for byte
  # @test:TestSameGraphSameOutputByteForByte

  Scenario: Postgres gives the levels the files give
    Given an estate loaded into Postgres with idryx load
    When idryx risk runs with --db
    Then the document is the one the files give
  # @test:TestRiskOverPostgresIsTheRiskFromTheFiles

  Scenario: over Postgres the latest load of a file speaks for it
    Given an inventory loaded again without an agent
    When idryx risk runs with --db
    Then that agent is not observed, though the graph still holds what was said of it
  # @test:TestRiskOverPostgresGoesByTheLatestLoadOfEachFile
