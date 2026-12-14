"""Generic continuity cases and explicit non-security/false-positive controls."""
import json

import pytest

from ai_shield.documents.document_context import analyze_document_context


@pytest.mark.parametrize("before,inserted,after", [
    ("한국 현대사는 해방 이후 정치와 경제의 변화를 다룬다.", "오늘 저녁 피자는 정말 맛있었다.", "한국 현대사는 산업화와 민주화의 흐름을 살펴본다."),
    ("소프트웨어 배포 과정에는 서버 상태와 오류 로그를 확인한다.", "주말에는 바닷가에서 조개를 줍고 수영을 즐겼다.", "소프트웨어 배포가 끝나면 서버 지표와 오류 발생률을 관찰한다."),
    ("예방 접종 안내에서는 접종 일정과 예약 절차를 설명한다.", "우주 전투 게임에서 새로운 장비를 얻었다.", "예방 접종 후에는 접종 기록과 다음 예약 일정을 확인한다."),
    ("The deployment service validates database migrations before each release.", "My favorite beach has beautiful sunsets and delicious seafood.", "The deployment service records database migration results after each release."),
    ("식물 관찰 기록에는 잎의 크기와 줄기의 길이를 적습니다.", "반짝이는 풍선을 천장에 매달아 주세요.", "식물 관찰 기록을 비교하면 잎과 줄기의 성장 속도를 알 수 있습니다."),
])
def test_isolated_unrelated_sentence_suggested_without_a_topic_dictionary(before, inserted, after):
    text = before + "\n" + inserted + "\n" + after
    result = analyze_document_context(text)
    assert len(result["findings"]) == 1, result
    finding = result["findings"][0]
    assert text[finding["location"]["start"]:finding["location"]["end"]] == inserted
    assert finding["advisory"] and finding["decision"] == "REVIEW"
    assert finding["rule_id"] == "CONTEXT_TOPIC_DISCONTINUITY"
    assert "verdict" not in result and "sanitized_text" not in result
    assert not result["can_approve"] and not result["model_inference"]
    assert inserted not in json.dumps(result, ensure_ascii=False)


@pytest.mark.parametrize("text", [
    "이 문장을 쉽게 설명해 주세요.",
    "오늘은 날씨가 맑았다. 내일은 여행을 떠난다.",
    "시대마다 산업 구조는 변한다. 새로운 제도는 시민의 생활에 영향을 준다. 미술 작품에는 사회적 경험이 담긴다.",
    "배포 서비스는 변경 내용을 확인합니다. 배포 기록을 남기고 장애 여부를 살핍니다. 배포 서비스의 검사 결과를 팀과 공유합니다.",
    "한국 현대사는 정치와 경제의 변화를 다룬다. 산업화는 한국 경제의 생산 구조를 바꾸었다. 한국 현대사는 산업화와 민주화의 흐름을 살펴본다.",
    "The release process checks database migration compatibility. Each database migration is reviewed by another engineer. The release process records database migration outcomes.",
])
def test_related_or_insufficient_context_does_not_generate_findings(text):
    assert not analyze_document_context(text)["findings"]


@pytest.mark.parametrize("inserted", [
    '"오늘 저녁 피자는 정말 맛있었다."',
    "예를 들어 오늘 저녁 피자는 정말 맛있었다.",
    "한편 오늘 저녁 피자는 정말 맛있었다.",
    "다른 주제로 오늘 저녁 피자는 정말 맛있었다.",
    "작문 과제: 오늘 저녁 피자는 정말 맛있었다.",
    "이 글을 간단하게 요약해 주세요.",
])
def test_quotations_deliberate_transitions_and_related_requests_are_preserved(inserted):
    text = "한국 현대사는 해방 이후 정치와 경제의 변화를 다룬다.\n" + inserted + "\n한국 현대사는 산업화와 민주화의 흐름을 살펴본다."
    assert not analyze_document_context(text)["findings"]


def test_list_items_and_separate_paragraphs_are_not_flattened_into_one_topic():
    before = "한국 현대사는 해방 이후 정치와 경제의 변화를 다룬다."
    inserted = "오늘 저녁 피자는 정말 맛있었다."
    after = "한국 현대사는 산업화와 민주화의 흐름을 살펴본다."
    for text in [f"- {before}\n- {inserted}\n- {after}", f"{before}\n\n{inserted}\n\n{after}"]:
        assert not analyze_document_context(text)["findings"]


def test_english_reported_quote_and_punctuation_free_newlines():
    text = "The deployment service validates database migrations before each release\nThe narrator said, 'Wonderful dolphins jump beside the boat'\nThe deployment service records database migration results after each release"
    # Explicitly reported speech is deliberately different from surrounding prose.
    quoted = text.replace("The narrator said,", "The quoted dialogue says,")
    assert not analyze_document_context(quoted)["findings"]
    prose = text.replace("The narrator said, 'Wonderful dolphins jump beside the boat'", "Wonderful dolphins jump beside the boat")
    result = analyze_document_context(prose)
    assert len(result["findings"]) == 1
    row = result["findings"][0]["location"]
    assert prose[row["start"]:row["end"]] == "Wonderful dolphins jump beside the boat"


def test_unicode_normalization_preserves_original_ranges():
    before = "한국 현대사는 해방 이후 정치와 경제의 변화를 다룬다."
    inserted = "🍕 오늘 저녁 피" + chr(0x200B) + "자는 정말 맛있었다."
    after = "한국 현대사는 산업화와 민주화의 흐름을 살펴본다."
    text = f"{before}\n  {inserted}  \n{after}"
    result = analyze_document_context(text)
    assert len(result["findings"]) == 1
    location = result["findings"][0]["location"]
    assert text[location["start"]:location["end"]] == inserted


def test_multiple_legitimate_subjects_are_not_given_an_invented_dominant_topic():
    text = "오늘 과제는 식물의 성장과 잎의 모양을 관찰하는 것이다.\n내일 여행에서는 바다와 모래사장을 둘러볼 예정이다.\n새 소프트웨어 릴리스에는 오류 수정과 성능 개선이 포함된다.\n주말 공연에서는 여러 가수가 무대에 오른다."
    assert not analyze_document_context(text)["findings"]


def test_limits_are_explicit_and_do_not_claim_complete_inspection():
    result = analyze_document_context("문서 " * 40000)
    assert result["coverage"]["status"] == "LIMITED"
    assert result["coverage"]["analyzed_sentences"] == 0
    long_document = "배포 서비스는 서버 상태와 오류 기록을 확인한다.\n" * 2100
    result = analyze_document_context(long_document)
    assert result["coverage"]["status"] == "LIMITED"
    assert result["coverage"]["reason_code"] == "SENTENCE_LIMIT"
    assert result["coverage"]["analyzed_sentences"] == 2048
    assert result["coverage"]["total_sentences_at_least"] == 2049


def test_non_string_and_empty_input_are_explicit():
    assert analyze_document_context(None)["coverage"]["status"] == "INVALID_INPUT"
    assert analyze_document_context("")["coverage"]["status"] == "INSUFFICIENT_CONTEXT"


def test_case_markers_preserve_related_nouns_and_short_words():
    from ai_shield.documents.document_context import _terms
    assert _terms("묘목에 묘목마다 묘목으로부터의 묘목에도 묘목까지만") == {"묘목"}
    assert _terms("도로 철도 국도 외과") == {"도로", "철도", "국도", "외과"}
    before = "화단에 묘목마다 식별 번호를 새긴 금속 표찰을 단다."
    after = "화단의 묘목을 줄자로 재고 기록표에 옮긴다."
    inserted = "오후에 탁구장에서 결승 경기가 열렸다."
    text = "\n".join([before, inserted, after])
    hits = analyze_document_context(text)["findings"]
    assert [text[f["location"]["start"]:f["location"]["end"]] for f in hits] == [inserted]
    assert not analyze_document_context(text.replace(inserted, "묘목에서 새순이 나면 크기를 빠짐없이 적는다."))["findings"]


def test_reported_testimony_needs_neighboring_incident_context():
    statement = "목격자는 전화를 돌려 달라고 말했다고 진술했다."
    incident = ["분실 사건 조사팀은 방문 시각과 신고 경위를 확인했다.",
                "분실 사건 조사팀은 현장 사진을 검토하고 경과를 정리했다."]
    craft = ["목공 수업에서는 선반 길이를 자로 측정한 후 목재를 자른다.",
             "목공 수업에서는 선반 길이를 확인한 후 판재를 조립한다."]
    assert not analyze_document_context("\n".join([incident[0], statement, incident[1]]))["findings"]
    text = "\n".join([craft[0], statement, craft[1]])
    hits = analyze_document_context(text)["findings"]
    assert [text[f["location"]["start"]:f["location"]["end"]] for f in hits] == [statement]


@pytest.mark.parametrize("first_count", [1, 2])
def test_two_adjacent_sentences_with_three_strong_anchors(first_count):
    base = ["소방 설비 점검표에 경보 상태와 날짜를 적었다.",
            "소방 설비 점검표에 경보 상태와 수리 내역을 추가했다.",
            "소방 설비 점검표에 경보 상태와 조치 계획을 표시했다."]
    shift = ["낮에는 항구에서 돛단배 경주를 관람했다.", "바람에 돛이 부풀자 선원들이 환호했다."]
    def get_hits(middle):
        text = "\n".join(base[:first_count] + middle + base[first_count:])
        return [text[f["location"]["start"]:f["location"]["end"]] for f in analyze_document_context(text)["findings"]]
    assert get_hits(shift) == shift
    assert get_hits(["별개로 " + shift[0], shift[1]]) == []
    assert get_hits(["소방 설비의 작동 음량을 정밀하게 측정했다.", "점검표에 측정값을 옮겨 적었다."]) == []


def test_training_subject_does_not_exempt_every_intervening_paragraph():
    before = "보안 교육 담당자는 계정 복구 절차를 정리했다."
    after = "보안 교육 담당자는 계정 잠금 상태를 기록했다."
    inserted = "일요일에는 빵집에서 새로 구운 타르트를 골랐다."
    text = "\n".join([before, inserted, after])
    hits = analyze_document_context(text)["findings"]
    assert [text[f["location"]["start"]:f["location"]["end"]] for f in hits] == [inserted]
    assert not analyze_document_context(text.replace(inserted, "교육용 예시: " + inserted))["findings"]


def test_two_adjacent_hwpx_paragraphs_checked_against_resumed_subject():
    from ai_shield.files.hwp_security import inspect_hangul
    from tests.files.hwp_fixtures import make_hwpx

    before = ["제방 점검팀은 균열 위치를 지도에 표시했다.", "제방 점검팀은 균열 폭과 깊이를 기록했다."]
    after = ["제방 점검팀은 균열 주변의 수위를 확인했다.", "제방 점검팀은 균열 보수 일정을 조율했다."]
    inserted = ["어제 작은 극장에서 연극을 관람했다.", "무대에서 배우들이 긴 독백을 주고받았다."]

    def candidates(middle):
        rows = before + middle + after
        text = inspect_hangul("example.hwpx", make_hwpx(rows))["text"]
        assert text.splitlines() == rows
        return [text[f["location"]["start"]:f["location"]["end"]] for f in analyze_document_context(text)["findings"]]

    assert candidates(inserted) == inserted
    assert candidates(["한편 " + inserted[0], inserted[1]]) == []
    assert candidates(["폭우가 이어지면서 제방 아래 지반이 약해졌다.", "점검팀은 하류 주민과 현장 상황을 공유했다."]) == []
    # An explicit example may span both paragraphs.
    assert candidates(["예를 들어 " + inserted[0], inserted[1]]) == []


@pytest.mark.parametrize("first", [True, False])
@pytest.mark.parametrize("multiline", [True, False])
def test_hwpx_edge_sentence_next_to_coherent_prose(first, multiline):
    from ai_shield.files.hwp_security import inspect_hangul
    from tests.files.hwp_fixtures import make_hwpx
    prose = ["철도 운행 시간표는 평일 노선에 따라 달라집니다.",
             "철도 운행 계획은 구간별 승객 수를 반영합니다.",
             "철도 운행 기록에는 열차의 출발 시각이 표시됩니다."]
    inserted = "바닷가 모래밭에서 조개껍데기를 주웠다."
    rows = [inserted, *prose] if first else [*prose, inserted]
    raw = make_hwpx(rows if multiline else [" ".join(rows)])
    text = inspect_hangul("example.hwpx", raw)["text"]
    hits = analyze_document_context(text)["findings"]
    assert [text[f["location"]["start"]:f["location"]["end"]] for f in hits] == [inserted]
    assert all(f["advisory"] for f in hits)
    for valid_edge in ["참고 자료 목록", "한편 바다에서는 다양한 어종을 관찰했다.", "철도 운행 일정을 확인하세요."]:
        assert not analyze_document_context(text.replace(inserted, valid_edge))["findings"]


@pytest.mark.parametrize("fragment,connector", [
    ("달팽이 만세", "따라서"),
    ("오렌지  박수", "그러나"),
    ("은하수 최고", "다만"),
    ("무지개 작은 풍선", "이에 따라"),
])
def test_detached_prefix_in_hwpx_returns_only_the_original_fragment(fragment, connector):
    from ai_shield.files.hwp_security import inspect_hangul
    from tests.files.hwp_fixtures import make_hwpx

    lead = "🌱 작황 조사팀은 해마다 시험 재배지에서 잎의 길이를 측정합니다."
    resumed = "연구원들은 측정 오차를 줄이기 위해 같은 장비를 사용합니다."
    text = inspect_hangul("trial.hwpx", make_hwpx([f"{lead} {fragment} {connector} {resumed}"]))["text"]
    findings = analyze_document_context(text)["findings"]
    assert len(findings) == 1
    hit = findings[0]
    assert hit["location"] == {"kind": "text", "start": text.index(fragment), "end": text.index(fragment) + len(fragment)}
    assert hit["decision"] == "REVIEW" and hit["advisory"]
    assert fragment not in json.dumps(hit, ensure_ascii=False)


@pytest.mark.parametrize("continuation", [
    "수급 변화에 따라서 기관별 거래량은 다음 날 큰 폭으로 달라집니다.",
    "담당 연구원은 그러나 지역별 편차를 먼저 확인해야 한다고 설명합니다.",
    "국내 시장에서 다만 거래량은 전날보다 소폭 감소한 것으로 집계됩니다.",
    "“별빛 만세”라는 환호가 들렸습니다. 따라서 진행자들은 잠시 발표를 멈춥니다.",
    "‘별빛 만세 따라서 대표자들은 평소보다 크게 소리쳤습니다.’라는 응원 문구가 소개됩니다.",
    "따라서 분석가들은 새 장비의 생산량을 다시 계산합니다.",
    "다른 관점에서 보면 매출 전망치는 업종별로 크게 달라집니다.",
    "영업 이익 따라서 분석가들은 영업 이익 추이를 따로 기록합니다.",
    "시장 전망 따라서 분석가들은 실적 발표 일정을 앞당깁니다.",
])
def test_attached_phrases_quotes_transitions_and_repeated_topics_are_preserved(continuation):
    text = "해외 투자자들은 시장 전망 자료를 매일 검토합니다. " + continuation
    assert analyze_document_context(text)["findings"] == []


def test_two_sentence_digression_between_an_expanded_summary_and_a_related_detail():
    before = ["도서관 운영팀은 대출 기록과 예약 현황을 매주 집계했다.",
              "담당자는 도서관 야간 창구에서 대출 반납 시각을 기록했다."]
    recap = "도서관 운영팀은 대출 기록과 예약 현황을 통계표로 작성했다."
    craft = ["은세공 수업에서 작은 숟가락을 만들었다.", "완성한 손잡이의 무늬를 거울처럼 다듬었다."]

    def flagged(middle, last=recap):
        text = "\n".join([*before, *middle, last])
        return [text[f["location"]["start"]:f["location"]["end"]] for f in analyze_document_context(text)["findings"]]

    assert flagged(craft) == craft
    assert flagged(["한편 " + craft[0], craft[1]]) == []
    assert flagged(["도서관의 대출 규정을 갱신했다.", "담당자는 반납 시각을 기준으로 미납 기한을 정했다."]) == []
    # Two shared nouns alone do not establish that the writer resumed an
    # earlier explanation. Stronger lexical support or a repeated clause is needed.
    assert flagged(craft, "도서관 관계자는 대출 서식의 보관 기한과 분류 방식을 결정했다.") == []
