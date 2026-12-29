Feature: detect can run again on an interval, in one process

  An operator who wants detection to keep running starts one process with
  --every. Each pass reads its inputs anew, each finding reaches each
  destination once, and only a signal or a configuration that no later pass
  could mend ends it.

  Scenario: a pass runs at the start and then at each interval
    Given an agent inventory with a finding
    When idryx detect runs with --every 1h
    Then a pass runs at once and another after each hour
  # @test:TestDetectWithEveryRunsAgainAfterTheInterval

  Scenario: an interval outside 10m to 168h is refused before any pass
    Given an agent inventory
    When idryx detect runs with --every 9m59s or with --every 168h0m1s
    Then it fails naming the range and reports nothing
  # @test:TestEveryRefusesAnIntervalOutsideTheRange

  Scenario: an interval of zero is one pass, as without the flag
    Given an agent inventory
    When idryx detect runs with --every 0
    Then it prints the report once, waits for nothing and exits as a run without the flag
  # @test:TestEveryZeroIsOnePass

  Scenario: a finding reaches each sink once
    Given a webhook, a Slack address, an OTLP collector and an event journal
    When three passes find the same things
    Then each of the four receives them once
  # @test:TestEveryDeliversAFindingToEachSinkOnce

  Scenario: a sink that refused is tried again, and the others are not
    Given a Slack address that refuses the first delivery
    When the next pass runs
    Then Slack receives the findings and the webhook receives nothing more
  # @test:TestEveryRetriesAFailedSinkAndOnlyThatSink

  Scenario: a finding that went away and came back is delivered again
    Given a delivered finding
    When a pass no longer finds it and a later pass finds it
    Then it is delivered a second time
  # @test:TestEveryDeliversAFindingThatWentAwayAndCameBack

  Scenario: a finding whose severity rose is delivered again
    Given a delivered medium finding
    When the identity gains an admin permission and the finding becomes high
    Then it is delivered again
  # @test:TestEveryDeliversAgainWhenSeverityRises

  Scenario: a figure that grew does not make a new finding
    Given a delivered finding whose summary counts what was seen
    When a later pass counts more of it
    Then the finding is the same one
  # @test:TestEveryAGrownFigureIsTheSameFinding

  Scenario: two passes never run at once
    Given a pass that takes longer than the interval
    When the interval ends
    Then the next pass waits for it and then starts at once
  # @test:TestEveryNeverRunsTwoPassesAtOnce

  Scenario: a pass that failed does not end the run
    Given an input that is missing for one pass
    When the next pass runs
    Then the reason was on stderr, the run goes on and nothing delivered is sent again
  # @test:TestEveryAFailedPassForgetsNothing

  Scenario: a database that is not up yet does not end the run
    Given a database that refuses connections
    When idryx detect runs with --db and --every
    Then each pass says why it failed and the next one tries again
  # @test:TestEveryAFirstPassWithNoDatabaseDoesNotEndTheRun

  Scenario: what no later pass could mend ends the run at its start
    Given a bad source name, severity, address or journal configuration, or an input that is a pipe
    When idryx detect runs with --every
    Then it fails before the first pass
  # @test:TestEveryRefusesAtStartWhatCannotHeal

  Scenario: a signal between passes ends the run cleanly
    Given a run waiting for its next pass
    When it receives SIGTERM or SIGINT
    Then it exits without an error
  # @test:TestEveryASignalBetweenPassesEndsTheRunWithoutAnError

  Scenario: a signal during a pass is honoured within a bounded time
    Given a pass in progress
    When the signal arrives
    Then the pass finishes, or is left after eight seconds
  # @test:TestEveryASignalDuringAPassIsBounded

  Scenario: the journal holds no half line when the process ends
    Given a journal line being written
    When the pass is left
    Then that line is finished and no other begins
  # @test:TestEveryAnAbandonedPassWritesNoFurtherLine

  Scenario: a name that reads like a count is a name
    Given two findings that differ only in a name with a figure in it
    When both are found by one run
    Then each is delivered
  # @test:TestANameThatReadsLikeAFigureIsAName

  Scenario: one more member of a set the summary only counts is news
    Given an agent that reaches more admins than a summary names
    When it reaches one more, or another in place of one that is not named
    Then the finding is delivered again
  # @test:TestAnotherMemberOfWhatWasFoundIsAnotherFinding
