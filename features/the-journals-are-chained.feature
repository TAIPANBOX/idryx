Feature: the journals idryx writes are chained

  A witness of the event bus takes a line with no prev_hash, or with one that
  does not match, for a restarted stream. Both journals of idryx carry the
  chain of agent-passport SPEC 6.5.

  Scenario: a restart of serve continues the chain of the levels
    Given a journal of levels written by one process
    When another process writes to it
    Then no line of the file reads as a restart
  # @test:TestTheRiskJournalIsChainedThroughRestarts

  Scenario: a journal of an earlier release is chained from its last line
    Given a journal of levels with no prev_hash on any line
    When the first new records are written
    Then each carries the hash of the line before it
  # @test:TestAnUnchainedJournalIsChainedFromItsLastLine

  Scenario: a cut last line is one restart
    Given a journal whose last line was cut
    When records are written after it
    Then the first of them starts a chain and the rest continue it
  # @test:TestATornLastLineIsOneRestart

  Scenario: a rotated journal starts a chain of its own
    Given a journal of levels that was moved away
    When the next record is written
    Then the new file and the old one each hold one unbroken chain
  # @test:TestARotatedRiskJournalStartsAChainOfItsOwn

  Scenario: the findings of two runs of detect are one chain
    Given a findings journal written by one run
    When another run adds to it
    Then no line of the file reads as a restart
  # @test:TestTheFindingsJournalIsChainedAcrossRuns
